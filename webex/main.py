# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Webex Audio Forking Middleware for Google Cloud Dialogflow & Agent Assist."""

from concurrent import futures
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import json
import logging
import os
import queue
import threading
import time
from typing import Callable, Generator, Iterator, Optional
import uuid

import conversationAudioForking_pb2 as webex_pb2
import conversationAudioForking_pb2_grpc as webex_grpc
from google.api_core.client_options import ClientOptions
from google.api_core.exceptions import AlreadyExists, GoogleAPICallError
from google.cloud import dialogflow_v2beta1 as dialogflow
import grpc
import jwt
from jwt.algorithms import RSAAlgorithm
import redis
from redis.backoff import ExponentialBackoff
from redis.retry import Retry
import requests

DATASOURCE_URL_KEY: str = "com.cisco.datasource.url"
DATASOURCE_SCHEMA_KEY: str = "com.cisco.datasource.schema.uuid"

CISCO_TO_DF_ENCODING: dict[int, dialogflow.AudioEncoding] = {
    1: dialogflow.AudioEncoding.AUDIO_ENCODING_LINEAR_16,
    2: dialogflow.AudioEncoding.AUDIO_ENCODING_MULAW,
    3: dialogflow.AudioEncoding.AUDIO_ENCODING_ALAW,
}


class ConversationIdFilter(logging.Filter):
    """A logging filter that ensures every log record has a conversationId attribute."""

    def filter(self, record: logging.LogRecord) -> bool:
        """Filters the log record and adds conversationId if missing.

        Args:
            record: The log record to be filtered.

        Returns:
            True to indicate the record should be logged.
        """
        if not hasattr(record, "conversationId"):
            record.conversationId = "System"
        return True


logging.basicConfig(
    level=logging.DEBUG,
    format="%(asctime)s - %(levelname)s - [%(conversationId)s] - %(message)s",
)
for handler in logging.root.handlers:
    handler.addFilter(ConversationIdFilter())


def get_logger(conversation_id: str = "") -> logging.LoggerAdapter:
    """Creates and returns a logger adapter with a specific conversation ID.

    Args:
        conversation_id: The conversation ID to inject into logs. Defaults to "".

    Returns:
        A LoggerAdapter instance configured with the conversation ID.
    """
    logger = logging.getLogger("Webex-Stub")
    logger.setLevel(logging.DEBUG)
    return logging.LoggerAdapter(logger, {"conversationId": conversation_id})


default_logger: logging.LoggerAdapter = get_logger("System")


def extract_token(auth_header: str) -> str:
    """Extracts the bearer token from the authorization header.

    Args:
        auth_header: The Authorization header value.

    Returns:
        The extracted token string, or the raw header if not prefixed with 'Bearer '.
    """
    if not auth_header:
        return ""
    if auth_header.lower().startswith("bearer "):
        return auth_header[7:].strip()
    return auth_header.strip()


class JWTAuthorizationInterceptor(grpc.ServerInterceptor):
    """gRPC Server Interceptor that authorizes incoming requests using JWT tokens."""

    def __init__(
        self,
        list_valid_issuers: Optional[list[str]] = None,
        valid_datasource_url: Optional[str] = None,
        valid_datasource_schema_uuid: Optional[str] = None,
        bypass_sig_verify: Optional[bool] = None,
    ) -> None:
        """Initializes the JWT authorization interceptor.

        Args:
            list_valid_issuers: Optional list of valid JWT issuers.
            valid_datasource_url: Optional expected datasource URL claim.
            valid_datasource_schema_uuid: Optional expected schema UUID claim.
            bypass_sig_verify: Optional flag to bypass signature verification (testing only).
        """
        self.identity_broker_url: str = os.getenv(
            "IDENTITY_BROKER_URL", "https://idbroker.webex.com"
        )
        self.valid_datasource_url: Optional[str] = (
            valid_datasource_url or os.getenv("DATASOURCE_URL")
        )
        self.valid_datasource_schema_uuid: Optional[str] = (
            valid_datasource_schema_uuid or os.getenv("DATASOURCE_SCHEMA_UUID")
        )

        if bypass_sig_verify is not None:
            self.bypass_sig_verify: bool = bypass_sig_verify
        else:
            self.bypass_sig_verify = (
                os.getenv("BYPASS_JWT_SIGNATURE_VERIFICATION", "false").lower()
                == "true"
            )

        if list_valid_issuers:
            self.list_valid_issuers: list[str] = list_valid_issuers
        else:
            valid_issuers_env = os.getenv("VALID_ISSUERS")
            if valid_issuers_env:
                self.list_valid_issuers = [
                    iss.strip()
                    for iss in valid_issuers_env.split(",")
                    if iss.strip()
                ]
            else:
                self.list_valid_issuers = [
                    "https://idbroker.webex.com/idb",
                    "https://idbroker-eu.webex.com/idb",
                    "https://idbroker-b-us.webex.com/idb",
                    "https://idbroker-ca.webex.com/idb",
                    "https://idbrokerbts.webex.com/idb",
                    "https://idbrokerbts-eu.webex.com/idb",
                ]
        self.jwk_cache: dict[str, dict[str, object]] = {}

    def fetch_public_keys(self, issuer_url: str) -> dict[str, object]:
        """Fetches the public keys for JWT signature validation from the issuer.

        Args:
            issuer_url: The URL of the JWT token issuer.

        Returns:
            A dictionary containing the JWKs public keys.
        """
        cached_val = self.jwk_cache.get(issuer_url)
        if cached_val:
            expiration = cached_val.get("expiration_at", 0)
            if isinstance(expiration, (int, float)) and expiration > time.time():
                keys = cached_val.get("keys")
                if isinstance(keys, dict):
                    return keys

        url = f"{issuer_url or (self.identity_broker_url + '/idb')}/oauth2/v2/keys/verificationjwk"
        default_logger.info("Fetching public keys from %s", url)
        try:
            response = requests.get(url, timeout=10)
            default_logger.debug(
                "Response status from idbroker: %d", response.status_code
            )
            if response.status_code == 200:
                keys = response.json()
                self.jwk_cache[issuer_url] = {
                    "keys": keys,
                    "expiration_at": time.time() + 3600,
                }
                return keys
            if cached_val:
                default_logger.warning(
                    "Failed to fetch public keys from %s (status %d), using cached keys.",
                    url,
                    response.status_code,
                )
                cached_keys = cached_val.get("keys")
                if isinstance(cached_keys, dict):
                    return cached_keys
            response.raise_for_status()
        except Exception as e:
            if cached_val:
                default_logger.warning(
                    "Failed to fetch public keys from %s, using cached keys. Error: %s",
                    url,
                    e,
                )
                cached_keys = cached_val.get("keys")
                if isinstance(cached_keys, dict):
                    return cached_keys
            raise e
        return {}

    def validate_jwt_token(self, token: str) -> tuple[bool, str]:
        """Validates a JWT token against cached public keys and specific claims.

        Args:
            token: The JWT bearer token string.

        Returns:
            Tuple of (is_valid, reason_string).
        """
        try:
            if not token:
                return False, "Token is empty or missing"

            unverified_header = jwt.get_unverified_header(token)
            unverified_claims = jwt.decode(
                token, options={"verify_signature": False}
            )

            issuer = unverified_claims.get("iss")
            default_logger.debug("Token issuer found: %s", issuer)
            if issuer not in self.list_valid_issuers:
                default_logger.error("Invalid issuer: %s", issuer)
                return False, "Invalid issuer"

            if self.bypass_sig_verify:
                default_logger.warning(
                    "JWT signature verification is BYPASSED (bypass_sig_verify is enabled)"
                )
                decoded_token = jwt.decode(
                    token,
                    options={"verify_signature": False, "verify_aud": False},
                )
            else:
                public_keys = self.fetch_public_keys(issuer)
                rsa_key = None
                target_kid = unverified_header.get("kid")
                key_list = public_keys.get("keys", [])
                if isinstance(key_list, list):
                    for jwk in key_list:
                        if isinstance(jwk, dict) and jwk.get("kid") == target_kid:
                            try:
                                rsa_key = RSAAlgorithm.from_jwk(jwk)
                                break
                            except Exception:
                                continue

                if not rsa_key:
                    return False, "RSA key not found in matching JWKs"

                decoded_token = jwt.decode(
                    token,
                    key=rsa_key,
                    algorithms=["RS256"],
                    issuer=issuer,
                    options={"verify_aud": False},
                )

            if (
                decoded_token.get("aud") is None
                or decoded_token.get("sub") is None
                or decoded_token.get("jti") is None
            ):
                return False, "Missing mandatory claims (aud, sub, jti)"

            if self.valid_datasource_url:
                token_datasource = decoded_token.get(DATASOURCE_URL_KEY)
                if token_datasource != self.valid_datasource_url:
                    if self.bypass_sig_verify:
                        default_logger.warning(
                            "DATASOURCE_URL check failed but bypassed (test mode): %s != %s",
                            token_datasource,
                            self.valid_datasource_url,
                        )
                    else:
                        return (
                            False,
                            f"Invalid {DATASOURCE_URL_KEY} claim: {token_datasource}",
                        )

            if self.valid_datasource_schema_uuid:
                token_schema = decoded_token.get(DATASOURCE_SCHEMA_KEY)
                if token_schema != self.valid_datasource_schema_uuid:
                    if self.bypass_sig_verify:
                        default_logger.warning(
                            "DATASOURCE_SCHEMA_UUID check failed but bypassed (test mode): %s != %s",
                            token_schema,
                            self.valid_datasource_schema_uuid,
                        )
                    else:
                        return (
                            False,
                            f"Invalid {DATASOURCE_SCHEMA_KEY} schema: {token_schema}",
                        )

            return True, "Valid"

        except jwt.ExpiredSignatureError:
            return False, "Token expired"
        except Exception as e:
            default_logger.error("Token validation failed: %s", str(e))
            return False, str(e)

    def intercept_service(
        self,
        continuation: Callable[
            [grpc.HandlerCallDetails], grpc.RpcMethodHandler
        ],
        handler_call_details: grpc.HandlerCallDetails,
    ) -> grpc.RpcMethodHandler:
        """Intercepts the service call to perform JWT authorization.

        Args:
            continuation: Next interceptor or final handler in the chain.
            handler_call_details: Metadata and details for the incoming call.

        Returns:
            An RpcMethodHandler that executes the call or aborts with UNAUTHENTICATED.
        """
        metadata = dict(handler_call_details.invocation_metadata)
        conversation_id = metadata.get("x-conversation-id", "UNKNOWN-CONV-ID")
        auth_header = metadata.get("authorization", "")

        conv_logger = get_logger(conversation_id)
        token = extract_token(auth_header)
        is_valid, reason = self.validate_jwt_token(token)

        if not is_valid:
            conv_logger.error("Authorization failed: %s", reason)

            def deny_call(
                ignored_request: object, context: grpc.ServicerContext
            ) -> None:
                context.abort(
                    grpc.StatusCode.UNAUTHENTICATED,
                    f"Authorization failed: {reason}",
                )

            return grpc.unary_unary_rpc_method_handler(deny_call)
        return continuation(handler_call_details)


def get_conversation_name_without_location(conversation_name: str) -> str:
    """Returns a conversation name formatted without its location id.

    Args:
        conversation_name: The full Dialogflow conversation resource name.

    Returns:
        The conversation resource name without the location element.
    """
    conversation_name_without_location = conversation_name
    if "/locations/" in conversation_name:
        name_array = conversation_name.split("/")
        conversation_name_without_location = "/".join(
            name_array[i] for i in [0, 1, -2, -1]
        )
    return conversation_name_without_location


class AudioForkingServicer(webex_grpc.ConversationAudioServicer):
    """gRPC Servicer for Webex Conversation Audio.

    Handles bidirectional streaming of audio from Webex to Google Cloud Dialogflow
    Agent Assist using the BiDiStreamingAnalyzeContent API.
    """

    def __init__(self) -> None:
        """Initializes the AudioForkingServicer with Dialogflow clients, Redis, and thread pool."""
        self.project_id: Optional[str] = os.getenv("GCP_PROJECT_ID")
        self.profile_id: Optional[str] = os.getenv("CONVERSATION_PROFILE_ID")

        # Initialize Redis
        self.redis_host: str = os.getenv("REDISHOST", "")
        self.redis_port: int = int(os.getenv("REDISPORT", "6379"))
        self.redis_client: Optional[redis.StrictRedis] = None
        if self.redis_host:
            try:
                self.redis_client = redis.StrictRedis(
                    host=self.redis_host,
                    port=self.redis_port,
                    socket_timeout=5,
                    socket_connect_timeout=5,
                    retry=Retry(ExponentialBackoff(cap=5, base=1), 5),
                    retry_on_error=[
                        redis.exceptions.ConnectionError,
                        redis.exceptions.TimeoutError,
                        redis.exceptions.ResponseError,
                    ],
                )
                self.redis_client.ping()
                default_logger.info(
                    "Valkey/Redis connection established successfully to %s:%d",
                    self.redis_host,
                    self.redis_port,
                )
            except Exception as e:
                default_logger.error(
                    "Failed to connect to Valkey/Redis during startup: %s", e
                )
                self.redis_client = None
        else:
            default_logger.warning(
                "REDISHOST not set — Valkey/Redis client will not be initialized."
            )

        # Determine region and project ID from profile ID, with fallback to env variables
        self.region: str = "global"
        if self.profile_id and self.profile_id.startswith("projects/"):
            parts = self.profile_id.split("/")
            if len(parts) > 1:
                self.project_id = parts[1]
            if "locations" in parts:
                idx = parts.index("locations")
                if idx + 1 < len(parts):
                    self.region = parts[idx + 1]

        if self.region == "global":
            if os.getenv("DIALOGFLOW_LOCATION"):
                self.region = os.getenv("DIALOGFLOW_LOCATION", "global")
            elif os.getenv("GCP_REGION"):
                self.region = os.getenv("GCP_REGION", "global")

        client_options = ClientOptions()
        if self.region != "global":
            api_endpoint = f"{self.region}-dialogflow.googleapis.com"
            client_options.api_endpoint = api_endpoint
            default_logger.info(
                "Using regional Dialogflow endpoint: %s", api_endpoint
            )
        else:
            api_endpoint = "dialogflow.googleapis.com"
            default_logger.info("Using global Dialogflow endpoint")

        self.api_endpoint: str = api_endpoint

        if self.project_id:
            client_options.quota_project_id = self.project_id

        self.conversations_client: dialogflow.ConversationsClient = (
            dialogflow.ConversationsClient(client_options=client_options)
        )
        self.participants_client: dialogflow.ParticipantsClient = (
            dialogflow.ParticipantsClient(client_options=client_options)
        )
        self.location_path: str = (
            self.conversations_client.common_location_path(
                self.project_id or "", self.region
            )
        )
        self.local_active_conversations: dict[str, str] = {}
        self.local_active_streams: dict[str, set[str]] = {}
        self.completion_timers: dict[str, threading.Timer] = {}
        try:
            self.completion_delay_seconds: float = float(
                os.getenv("CONVERSATION_COMPLETION_DELAY_SECONDS", "1.0")
            )
        except ValueError:
            self.completion_delay_seconds = 1.0
        self.lock: threading.RLock = threading.RLock()

        self.default_language_code: str = os.getenv(
            "DEFAULT_LANGUAGE_CODE", "en-US"
        )
        self.executor: ThreadPoolExecutor = ThreadPoolExecutor(
            max_workers=16, thread_name_prefix="webex-bg-worker"
        )

        try:
            import google.auth
            from google.auth.transport.requests import AuthorizedSession

            self.credentials, _ = google.auth.default()
            self.authed_session: Optional[AuthorizedSession] = (
                AuthorizedSession(self.credentials)
            )
            adapter = requests.adapters.HTTPAdapter(
                pool_connections=20, pool_maxsize=50, max_retries=2
            )
            self.authed_session.mount("https://", adapter)
            self.authed_session.mount("http://", adapter)
        except Exception as e:
            default_logger.warning(
                "Could not load Google application default credentials: %s. REST translation will fail.",
                e,
            )
            self.authed_session = None

        self.local_active_agents: dict[str, str] = {}
        default_logger.info(
            "Successfully initialized Dialogflow clients for location: %s",
            self.region,
        )

    def _add_active_stream(self, conversation_id: str, role_id: str) -> int:
        """Adds a stream role_id to active streams in Redis or local memory.

        Args:
            conversation_id: The conversation identifier.
            role_id: The stream role identifier.

        Returns:
            The total count of active streams for this conversation.
        """
        if self.redis_client:
            try:
                key = f"active_streams:{conversation_id}"
                self.redis_client.sadd(key, role_id)
                self.redis_client.expire(key, 86400)
                return int(self.redis_client.scard(key))
            except Exception as e:
                default_logger.error(
                    "Error adding active stream to Redis: %s", e
                )

        if conversation_id not in self.local_active_streams:
            self.local_active_streams[conversation_id] = set()
        self.local_active_streams[conversation_id].add(role_id)
        return len(self.local_active_streams[conversation_id])

    def _remove_active_stream(self, conversation_id: str, role_id: str) -> int:
        """Removes a stream role_id from active streams in Redis or local memory.

        Args:
            conversation_id: The conversation identifier.
            role_id: The stream role identifier.

        Returns:
            The remaining count of active streams for this conversation.
        """
        if self.redis_client:
            try:
                key = f"active_streams:{conversation_id}"
                self.redis_client.srem(key, role_id)
                count = int(self.redis_client.scard(key))
                if count == 0:
                    self.redis_client.delete(key)
                return count
            except Exception as e:
                default_logger.error(
                    "Error removing active stream from Redis: %s", e
                )

        if conversation_id in self.local_active_streams:
            self.local_active_streams[conversation_id].discard(role_id)
            count = len(self.local_active_streams[conversation_id])
            if count == 0:
                self.local_active_streams.pop(conversation_id, None)
            return count
        return 0

    def _get_active_streams_count(self, conversation_id: str) -> int:
        """Returns the number of active streams for a conversation.

        Args:
            conversation_id: The conversation identifier.

        Returns:
            Active stream count.
        """
        if self.redis_client:
            try:
                key = f"active_streams:{conversation_id}"
                return int(self.redis_client.scard(key))
            except Exception as e:
                default_logger.error(
                    "Error getting active streams count from Redis: %s", e
                )
        return len(self.local_active_streams.get(conversation_id, set()))

    def _get_conversation_name(self, conversation_id: str) -> str:
        """Retrieves Dialogflow conversation name by Webex conversation ID.

        Args:
            conversation_id: The Webex conversation ID.

        Returns:
            The Dialogflow conversation resource name, or empty string.
        """
        clean_id = conversation_id.removeprefix("CID-")
        if self.redis_client:
            try:
                hashed_key = hashlib.sha256(
                    clean_id.encode("utf-8")
                ).hexdigest()
                val = self.redis_client.get(hashed_key)
                if val:
                    return val.decode("utf-8")
            except Exception as e:
                default_logger.error(
                    "Error reading conversation mapping from Redis: %s", e
                )
        return self.local_active_conversations.get(clean_id, "")

    def _set_conversation_name(
        self, conversation_id: str, conversation_name: str
    ) -> None:
        """Saves Dialogflow conversation name mapping to Redis and local memory.

        Args:
            conversation_id: The Webex conversation ID.
            conversation_name: The full Dialogflow conversation resource name.
        """
        clean_id = conversation_id.removeprefix("CID-")
        if self.redis_client:
            try:
                hashed_key = hashlib.sha256(
                    clean_id.encode("utf-8")
                ).hexdigest()
                self.redis_client.set(hashed_key, conversation_name, ex=86400)
            except Exception as e:
                default_logger.error(
                    "Error writing conversation mapping to Redis: %s", e
                )
        self.local_active_conversations[clean_id] = conversation_name

    def _pop_conversation_name(self, conversation_id: str) -> str:
        """Deletes and returns Dialogflow conversation name mapping.

        Args:
            conversation_id: The Webex conversation ID.

        Returns:
            The removed Dialogflow conversation resource name.
        """
        clean_id = conversation_id.removeprefix("CID-")
        conversation_name = ""
        if self.redis_client:
            try:
                hashed_key = hashlib.sha256(
                    clean_id.encode("utf-8")
                ).hexdigest()
                val = self.redis_client.get(hashed_key)
                if val:
                    conversation_name = val.decode("utf-8")
                    self.redis_client.delete(hashed_key)
            except Exception as e:
                default_logger.error(
                    "Error deleting conversation mapping from Redis: %s", e
                )
        local_val = self.local_active_conversations.pop(clean_id, None)
        return conversation_name or local_val or ""

    def _get_or_create_dialogflow_conversation(
        self, conversation_id: str, logger: logging.LoggerAdapter
    ) -> str:
        """Retrieves an existing Dialogflow conversation or creates a new one.

        Args:
            conversation_id: The Webex conversation ID.
            logger: Logger instance.

        Returns:
            The Dialogflow conversation name.
        """
        with self.lock:
            existing_name = self._get_conversation_name(conversation_id)
            if existing_name:
                logger.debug(
                    "Found existing conversation for conversation_id %s: %s",
                    conversation_id,
                    existing_name,
                )
                return existing_name

            if self.profile_id and self.profile_id.startswith("projects/"):
                profile_path = self.profile_id
            else:
                profile_path = (
                    f"{self.location_path}/conversationProfiles/{self.profile_id}"
                )

            conv = dialogflow.Conversation(conversation_profile=profile_path)
            normalized_conv_id = f"CID-{conversation_id}"
            try:
                created_conv = self.conversations_client.create_conversation(
                    request={
                        "parent": self.location_path,
                        "conversation": conv,
                        "conversation_id": normalized_conv_id,
                    }
                )
                conv_name = created_conv.name
                logger.debug("Created Dialogflow Conversation: %s", conv_name)
            except AlreadyExists:
                conv_name = (
                    f"{self.location_path}/conversations/{normalized_conv_id}"
                )
                logger.debug(
                    "Conversation %s already exists. Checking lifecycle state...",
                    normalized_conv_id,
                )
                try:
                    existing_conv = (
                        self.conversations_client.get_conversation(
                            name=conv_name
                        )
                    )
                    if (
                        existing_conv.lifecycle_state
                        == dialogflow.Conversation.LifecycleState.COMPLETED
                    ):
                        logger.info(
                            "Existing conversation %s is COMPLETED. Creating a new conversation with suffix.",
                            conv_name,
                        )
                        suffix = str(int(time.time() * 1000))
                        new_conv_id = f"{normalized_conv_id}-{suffix}"
                        created_conv = (
                            self.conversations_client.create_conversation(
                                request={
                                    "parent": self.location_path,
                                    "conversation": conv,
                                    "conversation_id": new_conv_id,
                                }
                            )
                        )
                        conv_name = created_conv.name
                        logger.debug(
                            "Created new Dialogflow Conversation with suffix: %s",
                            conv_name,
                        )
                    else:
                        logger.debug(
                            "Existing conversation %s is IN_PROGRESS. Reusing it.",
                            conv_name,
                        )
                except Exception as ex:
                    logger.error(
                        "Error checking lifecycle state: %s. Reusing conv_name: %s",
                        ex,
                        conv_name,
                    )

            self._set_conversation_name(conversation_id, conv_name)
            self._publish_conversation_event(
                conv_name, "CONVERSATION_STARTED", logger
            )
            return conv_name

    def _create_dialogflow_participant(
        self,
        conversation_name: str,
        first_req: webex_pb2.ConversationAudioForkingRequest,
        logger: logging.LoggerAdapter,
    ) -> str:
        """Creates or reuses a Dialogflow participant and tracks human agents.

        Args:
            conversation_name: The Dialogflow conversation resource name.
            first_req: The first audio forking request containing participant role.
            logger: Logger instance.

        Returns:
            The participant resource name.
        """
        role = (
            "HUMAN_AGENT"
            if getattr(first_req.audio, "role", None) == 2
            else "END_USER"
        )
        participant_name = self._create_dialogflow_participant_internal(
            conversation_name, first_req, logger
        )
        if role == "HUMAN_AGENT":
            self._set_agent_participant(conversation_name, participant_name)
        return participant_name

    def _create_dialogflow_participant_internal(
        self,
        conversation_name: str,
        first_req: webex_pb2.ConversationAudioForkingRequest,
        logger: logging.LoggerAdapter,
    ) -> str:
        """Creates a new Dialogflow participant in the specified conversation using the SDK.

        Args:
            conversation_name: The Dialogflow conversation resource name.
            first_req: The initial audio request.
            logger: Logger instance.

        Returns:
            The participant resource name.
        """
        role_enum = (
            dialogflow.Participant.Role.HUMAN_AGENT
            if getattr(first_req.audio, "role", None) == 2
            else dialogflow.Participant.Role.END_USER
        )

        try:
            existing = self.participants_client.list_participants(
                parent=conversation_name
            )
            for p in existing.participants:
                if p.role == role_enum:
                    logger.debug(
                        "Re-using existing Dialogflow Participant via SDK: %s",
                        p.name,
                    )
                    return p.name
        except Exception as e:
            logger.warning("Failed to list participants via SDK: %s", e)

        part = dialogflow.Participant(role=role_enum)
        created_participant = self.participants_client.create_participant(
            parent=conversation_name, participant=part
        )
        logger.debug(
            "Created Dialogflow Participant via SDK: %s : %s",
            role_enum.name,
            created_participant.name,
        )
        return created_participant.name

    def _get_agent_participant(self, conversation_name: str) -> str:
        """Retrieves cached human agent participant resource name for a conversation.

        Args:
            conversation_name: The Dialogflow conversation resource name.

        Returns:
            Participant resource name or empty string.
        """
        if self.redis_client:
            try:
                val = self.redis_client.get(f"agent:{conversation_name}")
                if val:
                    return val.decode("utf-8")
            except Exception as e:
                default_logger.error(
                    "Error reading agent participant from Redis: %s", e
                )
        return self.local_active_agents.get(conversation_name, "")

    def _set_agent_participant(
        self, conversation_name: str, participant_name: str
    ) -> None:
        """Caches the human agent participant resource name in Redis and memory.

        Args:
            conversation_name: The Dialogflow conversation resource name.
            participant_name: The participant resource name.
        """
        if self.redis_client:
            try:
                self.redis_client.set(
                    f"agent:{conversation_name}", participant_name, ex=86400
                )
            except Exception as e:
                default_logger.error(
                    "Error writing agent participant to Redis: %s", e
                )
        self.local_active_agents[conversation_name] = participant_name

    def _find_agent_participant_uncached(
        self, conversation_name: str, logger: logging.LoggerAdapter
    ) -> str:
        """Queries Dialogflow API directly to find the human agent participant.

        Args:
            conversation_name: The Dialogflow conversation resource name.
            logger: Logger instance.

        Returns:
            Participant resource name or empty string.
        """
        try:
            response = self.participants_client.list_participants(
                parent=conversation_name
            )
            for p in response.participants:
                if p.role == dialogflow.Participant.Role.HUMAN_AGENT:
                    logger.debug(
                        "Found agent participant via SDK list: %s", p.name
                    )
                    self._set_agent_participant(conversation_name, p.name)
                    return p.name
        except Exception as e:
            logger.error("Failed to list participants to find agent: %s", e)
        return ""

    def _publish_suggestion(
        self,
        conversation_name: str,
        suggestion_result: dialogflow.SuggestionResult,
        logger: logging.LoggerAdapter,
    ) -> None:
        """Asynchronously dispatches suggestion publishing to the background worker pool.

        Args:
            conversation_name: The Dialogflow conversation resource name.
            suggestion_result: Suggestion result from Dialogflow.
            logger: Logger instance.
        """
        self.executor.submit(
            self._publish_suggestion_internal,
            conversation_name,
            suggestion_result,
            logger,
        )

    def _publish_suggestion_internal(
        self,
        conversation_name: str,
        suggestion_result: dialogflow.SuggestionResult,
        logger: logging.LoggerAdapter,
    ) -> None:
        """Directly publishes Agent Assist suggestions to the Redis UI channel.

        Args:
            conversation_name: The Dialogflow conversation resource name.
            suggestion_result: Suggestion result protobuf.
            logger: Logger instance.
        """
        if not self.redis_client:
            logger.warning(
                "Redis client not initialized, cannot publish suggestion."
            )
            return

        agent_participant = self._get_agent_participant(conversation_name)
        if not agent_participant:
            logger.warning(
                "Could not find agent participant for %s in cache. Trying uncached lookup...",
                conversation_name,
            )
            agent_participant = self._find_agent_participant_uncached(
                conversation_name, logger
            )
            if not agent_participant:
                logger.error(
                    "Could not find agent participant for %s. Cannot publish suggestion.",
                    conversation_name,
                )
                return

        try:
            conv_name_without_location = (
                get_conversation_name_without_location(conversation_name)
            )
            if self.redis_client.exists(conv_name_without_location) == 0:
                logger.debug(
                    "No SERVER_ID for conversation %s. Client not connected.",
                    conv_name_without_location,
                )
                return

            server_id_bytes = self.redis_client.get(conv_name_without_location)
            if not server_id_bytes:
                return
            server_id = server_id_bytes.decode("utf-8")

            result_dict = dialogflow.SuggestionResult.to_dict(suggestion_result)
            event_dict = {
                "conversation": conversation_name,
                "participant": agent_participant,
                "suggestionResults": [result_dict],
            }

            now_str = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            msg_data = {
                "conversation_name": conv_name_without_location,
                "data": json.dumps(event_dict),
                "data_type": "human-agent-assistant-event",
                "ack_time": now_str,
                "publish_time": now_str,
                "message_id": str(uuid.uuid4()),
            }

            channel = f"{server_id}:{conv_name_without_location}"
            self.redis_client.publish(channel, json.dumps(msg_data))
            logger.info(
                "Directly published suggestion to Redis channel %s", channel
            )
        except Exception as e:
            logger.error("Failed to publish suggestion to Redis: %s", e)

    def _publish_final_message(
        self,
        conversation_name: str,
        participant_name: str,
        role_str: str,
        content: str,
        utterance_message_id: str,
        logger: logging.LoggerAdapter,
        language_code: str = "",
    ) -> None:
        """Publishes a finalized message event directly to Redis channel for UI Modules.

        Args:
            conversation_name: The Dialogflow conversation resource name.
            participant_name: Participant name.
            role_str: Participant role string ('HUMAN_AGENT' or 'END_USER').
            content: Message transcript text.
            utterance_message_id: Unique message ID.
            logger: Logger instance.
            language_code: Language code of the utterance.
        """
        if not self.redis_client:
            logger.warning(
                "Redis client not initialized, cannot publish final message."
            )
            return

        try:
            conv_name_without_location = (
                get_conversation_name_without_location(conversation_name)
            )
            if self.redis_client.exists(conv_name_without_location) == 0:
                logger.debug(
                    "No SERVER_ID for conversation %s. Client not connected.",
                    conv_name_without_location,
                )
                return

            server_id_bytes = self.redis_client.get(conv_name_without_location)
            if not server_id_bytes:
                return
            server_id = server_id_bytes.decode("utf-8")

            message_name = f"{conversation_name}/messages/{utterance_message_id}"
            send_time = datetime.now(timezone.utc).strftime(
                "%Y-%m-%dT%H:%M:%S.%fZ"
            )
            lang_code = language_code or self.default_language_code

            message_payload: dict[str, object] = {
                "name": message_name,
                "content": content,
                "languageCode": lang_code,
                "participant": participant_name,
                "participantRole": role_str,
                "role": role_str,
                "sendTime": send_time,
                "createTime": send_time,
                "messageType": "TRANSCRIPT",
                "isFinal": True,
                "responseMessages": [],
            }

            event_dict = {
                "conversation": conversation_name,
                "type": "NEW_MESSAGE",
                "newMessagePayload": message_payload,
            }

            now_str = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            msg_data = {
                "conversation_name": conv_name_without_location,
                "data": json.dumps(event_dict),
                "data_type": "new-message-event",
                "ack_time": now_str,
                "publish_time": now_str,
                "message_id": utterance_message_id,
            }

            channel = f"{server_id}:{conv_name_without_location}"
            self.redis_client.publish(channel, json.dumps(msg_data))
            logger.info(
                "Directly published final message to Redis channel %s: '%s' (translation: '%s')",
                channel,
                content,
                translation,
            )
        except Exception as e:
            logger.error("Failed to publish final message to Redis: %s", e)

    def _publish_conversation_event(
        self,
        conversation_name: str,
        event_type: str,
        logger: logging.LoggerAdapter,
    ) -> None:
        """Publishes a conversation lifecycle event (e.g. CONVERSATION_STARTED) to Redis.

        Args:
            conversation_name: The Dialogflow conversation resource name.
            event_type: Event type string.
            logger: Logger instance.
        """
        if not self.redis_client:
            return

        try:
            conv_name_without_location = (
                get_conversation_name_without_location(conversation_name)
            )
            if self.redis_client.exists(conv_name_without_location) == 0:
                logger.debug(
                    "No SERVER_ID for conversation %s. Client not connected.",
                    conv_name_without_location,
                )
                return

            server_id_bytes = self.redis_client.get(conv_name_without_location)
            if not server_id_bytes:
                return
            server_id = server_id_bytes.decode("utf-8")

            event_dict = {
                "conversation": conversation_name,
                "type": event_type,
            }

            now_str = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            msg_data = {
                "conversation_name": conv_name_without_location,
                "data": json.dumps(event_dict),
                "data_type": "conversation-lifecycle-event",
                "ack_time": now_str,
                "publish_time": now_str,
                "message_id": str(uuid.uuid4()),
            }

            channel = f"{server_id}:{conv_name_without_location}"
            self.redis_client.publish(channel, json.dumps(msg_data))
            logger.info(
                "Directly published lifecycle event (%s) to Redis channel %s",
                event_type,
                channel,
            )
        except Exception as e:
            logger.error(
                "Failed to publish conversation lifecycle event to Redis: %s", e
            )

    def _publish_intermediate_transcript(
        self,
        conversation_name: str,
        recognition_result: dialogflow.StreamingRecognitionResult,
        role_str: str,
        utterance_message_id: str,
        logger: logging.LoggerAdapter,
    ) -> None:
        """Publishes non-final intermediate recognition results to Redis for real-time preview.

        Args:
            conversation_name: The Dialogflow conversation resource name.
            recognition_result: Intermediate recognition result.
            role_str: Participant role string.
            utterance_message_id: Message UUID.
            logger: Logger instance.
        """
        if not self.redis_client:
            logger.warning(
                "Redis client not initialized, cannot publish intermediate transcript."
            )
            return

        try:
            conv_name_without_location = (
                get_conversation_name_without_location(conversation_name)
            )
            if self.redis_client.exists(conv_name_without_location) == 0:
                logger.debug(
                    "No SERVER_ID for conversation %s. Client not connected.",
                    conv_name_without_location,
                )
                return

            server_id_bytes = self.redis_client.get(conv_name_without_location)
            if not server_id_bytes:
                return
            server_id = server_id_bytes.decode("utf-8")

            rec_payload = {
                "transcript": recognition_result.transcript,
                "isFinal": recognition_result.is_final,
                "stability": recognition_result.stability,
                "confidence": recognition_result.confidence,
                "messageType": "TRANSCRIPT",
            }
            event_dict = {
                "conversation": conversation_name,
                "type": "NEW_RECOGNITION_RESULT",
                "recognitionResult": rec_payload,
                "newRecognitionResultPayload": rec_payload,
            }

            now_str = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            msg_data = {
                "conversation_name": conv_name_without_location,
                "data": json.dumps(event_dict),
                "data_type": "new-recognition-result-notification-event",
                "ack_time": now_str,
                "publish_time": now_str,
                "message_id": str(uuid.uuid4()),
                "participant_role": role_str,
                "new_recognition_result_message_id": utterance_message_id,
            }

            channel = f"{server_id}:{conv_name_without_location}"
            self.redis_client.publish(channel, json.dumps(msg_data))
            logger.debug(
                "Directly published intermediate transcript to Redis channel %s: %s",
                channel,
                recognition_result.transcript,
            )
        except Exception as e:
            logger.error(
                "Failed to publish intermediate transcript to Redis: %s", e
            )

    def _generate_df_requests(
        self,
        first_req: Optional[webex_pb2.ConversationAudioForkingRequest],
        req_queue: queue.Queue,
        participant_name: str,
        cisco_encoding: int,
        sample_rate: int,
        logger: logging.LoggerAdapter,
    ) -> Generator[dialogflow.BidiStreamingAnalyzeContentRequest, None, None]:
        """Generates Dialogflow Bidi requests from Webex audio stream.

        Args:
            first_req: The first request received.
            req_queue: Queue containing incoming audio requests.
            participant_name: The Dialogflow participant name.
            cisco_encoding: Cisco audio encoding integer.
            sample_rate: Cisco audio sample rate in Hz.
            logger: Logger instance.

        Yields:
            Dialogflow BidiStreamingAnalyzeContentRequest objects.
        """
        df_encoding = CISCO_TO_DF_ENCODING.get(
            cisco_encoding, dialogflow.AudioEncoding.AUDIO_ENCODING_MULAW
        )
        logger.debug(
            "Dialogflow Config: encoding=%s, sample_rate=%d",
            df_encoding,
            sample_rate,
        )

        yield dialogflow.BidiStreamingAnalyzeContentRequest(
            config={
                "participant": participant_name,
                "voice_session_config": {
                    "input_audio_encoding": df_encoding,
                    "input_audio_sample_rate_hertz": sample_rate,
                },
            }
        )

        target_chunk_size = int(sample_rate * 0.04)  # 40ms buffer
        buffer = b""

        if first_req and first_req.HasField("audio"):
            buffer += first_req.audio.audio_data

        while True:
            req = req_queue.get()
            if req is None:
                break
            if req.HasField("audio"):
                buffer += req.audio.audio_data
                while len(buffer) >= target_chunk_size:
                    chunk = buffer[:target_chunk_size]
                    yield dialogflow.BidiStreamingAnalyzeContentRequest(
                        input={"audio": chunk}
                    )
                    buffer = buffer[target_chunk_size:]

        if buffer:
            yield dialogflow.BidiStreamingAnalyzeContentRequest(
                input={"audio": buffer}
            )

    def StreamConversationAudio(
        self,
        request_iterator: Iterator[webex_pb2.ConversationAudioForkingRequest],
        context: grpc.ServicerContext,
    ) -> Generator[webex_pb2.ConversationAudioForkingResponse, None, None]:
        """gRPC method for streaming conversation audio.

        Args:
            request_iterator: Iterator for incoming audio requests.
            context: gRPC servicer context.

        Yields:
            ConversationAudioForkingResponse objects.
        """
        metadata = dict(context.invocation_metadata())
        conversation_id = metadata.get("x-conversation-id", "")
        logger = get_logger(conversation_id or "UNKNOWN")

        role_id = "UNKNOWN-ROLE"
        role_str = "END_USER"
        logger.debug("New stream connection attempt received")
        sanitized_metadata = {
            k: (v if k.lower() != "authorization" else "***")
            for k, v in metadata.items()
        }
        logger.debug("Received metadata: %s", sanitized_metadata)

        try:
            first_req = next(request_iterator)
            req_conversation_id = getattr(
                first_req, "conversation_id", "UNKNOWN"
            )

            if not conversation_id or conversation_id == "UNKNOWN":
                conversation_id = req_conversation_id
                logger = get_logger(conversation_id)

            logger.debug(
                "Assigned conversation_id to stream: %s", conversation_id
            )

            conversation_name = self._get_or_create_dialogflow_conversation(
                conversation_id, logger
            )

            role = getattr(first_req.audio, "role", None)
            role_id = getattr(first_req.audio, "role_id", None) or f"role-{role}"

            with self.lock:
                timer = self.completion_timers.pop(conversation_id, None)
                if timer:
                    timer.cancel()
                    logger.debug(
                        "Cancelled pending completion timer for call %s",
                        conversation_id,
                    )
                active_count = self._add_active_stream(conversation_id, role_id)
                logger.debug(
                    "Added active stream %s for call %s. Total active streams: %d",
                    role_id,
                    conversation_id,
                    active_count,
                )

            req_queue: queue.Queue = queue.Queue()

            def consume_requests() -> None:
                try:
                    for req in request_iterator:
                        req_queue.put(req)
                except Exception as ex:
                    logger.error("Error in request consumer thread: %s", ex)
                finally:
                    req_queue.put(None)

            consumer_thread = threading.Thread(
                target=consume_requests,
                name=f"consumer-{conversation_id}-{role_id}",
                daemon=True,
            )
            consumer_thread.start()

            participant_name = self._create_dialogflow_participant(
                conversation_name, first_req, logger
            )
            role_str = (
                "HUMAN_AGENT"
                if getattr(first_req.audio, "role", None) == 2
                else "END_USER"
            )

            sample_rate = (
                first_req.audio.sample_rate_hertz
                if first_req and first_req.HasField("audio")
                else 8000
            )
            cisco_encoding = (
                first_req.audio.encoding
                if first_req and first_req.HasField("audio")
                else 2
            )

            lang_code = self.default_language_code
            current_first_req: Optional[
                webex_pb2.ConversationAudioForkingRequest
            ] = first_req

            while True:
                try:
                    current_utterance_message_id = str(uuid.uuid4())
                    responses = (
                        self.participants_client.bidi_streaming_analyze_content(
                            requests=self._generate_df_requests(
                                current_first_req,
                                req_queue,
                                participant_name,
                                cisco_encoding,
                                sample_rate,
                                logger,
                            )
                        )
                    )
                    current_first_req = None

                    for response in responses:
                        if response.recognition_result:
                            res = response.recognition_result
                            source_lang = (
                                res.language_code
                                if isinstance(
                                    getattr(res, "language_code", None), str
                                )
                                and res.language_code
                                else lang_code
                            )
                            logger.info(
                                "Dialogflow Transcription [%s] (is_final=%s, lang=%s): %s",
                                role_str,
                                res.is_final,
                                source_lang,
                                res.transcript,
                            )

                            if (
                                res.message_type == 1
                                and not res.is_final
                                and res.transcript.strip()
                            ):
                                self._publish_intermediate_transcript(
                                    conversation_name,
                                    res,
                                    role_str,
                                    current_utterance_message_id,
                                    logger,
                                )
                            elif res.is_final and res.transcript.strip():
                                final_text = res.transcript.strip()
                                msg_id = current_utterance_message_id

                                # Publish final transcript to Redis
                                self._publish_final_message(
                                    conversation_name=conversation_name,
                                    participant_name=participant_name,
                                    role_str=role_str,
                                    content=final_text,
                                    utterance_message_id=msg_id,
                                    logger=logger,
                                    language_code=source_lang,
                                )
                                current_utterance_message_id = str(uuid.uuid4())

                        if (
                            response.analyze_content_response
                            and response.analyze_content_response.human_agent_suggestion_results
                        ):
                            sugg_results = (
                                response.analyze_content_response.human_agent_suggestion_results
                            )
                            logger.info(
                                "Dialogflow Suggestions [%s]: Received %d suggestion result(s)",
                                role_str,
                                len(sugg_results),
                            )
                            for result in sugg_results:
                                if result.generate_suggestions_response:
                                    self._publish_suggestion(
                                        conversation_name, result, logger
                                    )

                    break

                except (grpc.RpcError, GoogleAPICallError) as e:
                    is_timeout = False
                    if isinstance(e, grpc.RpcError):
                        code = e.code()
                        details = e.details()
                        if (
                            code
                            in [
                                grpc.StatusCode.DEADLINE_EXCEEDED,
                                grpc.StatusCode.RESOURCE_EXHAUSTED,
                                grpc.StatusCode.OUT_OF_RANGE,
                            ]
                            or (
                                code == grpc.StatusCode.INVALID_ARGUMENT
                                and details
                                and "Did not receive any new request for"
                                in details
                            )
                            or code == grpc.StatusCode.ABORTED
                        ):
                            is_timeout = True
                    elif isinstance(e, GoogleAPICallError):
                        if e.code in [409, 408, 429, 504]:
                            is_timeout = True

                    if is_timeout:
                        logger.warning(
                            "Dialogflow stream timeout/reconnect: %s. Re-opening stream automatically...",
                            e,
                        )
                        continue
                    raise e

            logger.info(
                "On onCompleted on Audio Forking for conversationId [%s]: %s",
                role_str,
                conversation_id,
            )
            yield webex_pb2.ConversationAudioForkingResponse(
                status_message="SUCCESS"
            )

        except StopIteration:
            logger.warning("Stream ended before first request was received")
            yield webex_pb2.ConversationAudioForkingResponse(
                status_message="NO_AUDIO"
            )
        except grpc.RpcError:
            raise
        except Exception as e:
            logger.error(
                "Error occurred on Audio Forking for conversationId %s: %s",
                conversation_id,
                e,
            )
            context.abort(grpc.StatusCode.INTERNAL, str(e))
        finally:
            if conversation_id != "UNKNOWN" and role_id != "UNKNOWN-ROLE":
                with self.lock:
                    active_count = self._remove_active_stream(
                        conversation_id, role_id
                    )
                    logger.debug(
                        "Removed active stream %s for call %s. Remaining active streams: %d",
                        role_id,
                        conversation_id,
                        active_count,
                    )

                    if active_count == 0:

                        def _complete() -> None:
                            global_count = self._get_active_streams_count(
                                conversation_id
                            )
                            if global_count > 0:
                                logger.info(
                                    "Aborting completion for call %s: %d active streams still registered globally.",
                                    conversation_id,
                                    global_count,
                                )
                                return

                            with self.lock:
                                self.completion_timers.pop(
                                    conversation_id, None
                                )
                                conversation_name = (
                                    self._pop_conversation_name(conversation_id)
                                )

                            if conversation_name:
                                try:
                                    logger.info(
                                        "Completing Dialogflow conversation for call_id: %s, conversation: %s",
                                        conversation_id,
                                        conversation_name,
                                    )
                                    self.conversations_client.complete_conversation(
                                        name=conversation_name
                                    )
                                    self._publish_conversation_event(
                                        conversation_name,
                                        "CONVERSATION_FINISHED",
                                        logger,
                                    )
                                    logger.info(
                                        "Successfully completed Dialogflow conversation: %s",
                                        conversation_name,
                                    )
                                except Exception as err:
                                    logger.error(
                                        "Failed to complete Dialogflow conversation %s: %s",
                                        conversation_name,
                                        err,
                                    )

                        if self.completion_delay_seconds > 0:
                            timer = threading.Timer(
                                self.completion_delay_seconds, _complete
                            )
                            timer.daemon = True
                            self.completion_timers[conversation_id] = timer
                            timer.start()
                            logger.debug(
                                "Scheduled completion timer for call %s in %.1f seconds.",
                                conversation_id,
                                self.completion_delay_seconds,
                            )
                        else:
                            logger.debug(
                                "Completing call %s immediately.",
                                conversation_id,
                            )
                            _complete()


class HoneypotTracker(grpc.GenericRpcHandler):
    """A gRPC handler that tracks attempts to access unknown methods."""

    def service(
        self, handler_call_details: grpc.HandlerCallDetails
    ) -> Optional[grpc.RpcMethodHandler]:
        """Logs attempts to call non-existent methods.

        Args:
            handler_call_details: Details about the incoming call.

        Returns:
            None to indicate no method handler found.
        """
        method = handler_call_details.method
        if (
            method
            != "/com.cisco.wcc.ccai.media.v1.ConversationAudio/StreamConversationAudio"
        ):
            default_logger.warning(
                "Unknown gRPC method attempt detected: %s", method
            )
        return None


def serve() -> None:
    """Starts the gRPC server and waits for termination."""
    server = grpc.server(
        futures.ThreadPoolExecutor(max_workers=10),
        interceptors=(JWTAuthorizationInterceptor(),),
    )
    server.add_generic_rpc_handlers([HoneypotTracker()])
    webex_grpc.add_ConversationAudioServicer_to_server(
        AudioForkingServicer(), server
    )

    port = os.getenv("PORT", "8080")
    server.add_insecure_port(f"[::]:{port}")
    default_logger.info("server started at port : %s", port)

    server.start()
    server.wait_for_termination()


if __name__ == "__main__":
    serve()
