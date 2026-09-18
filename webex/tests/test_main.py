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

"""Unit tests for the Webex Audio Forking gRPC service."""

import os
import sys
import unittest
from unittest.mock import MagicMock, patch

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ["GCP_PROJECT_ID"] = "dummy-project"
os.environ["CONVERSATION_PROFILE_ID"] = "dummy-profile"
os.environ["CONVERSATION_COMPLETION_DELAY_SECONDS"] = "5.0"

import conversationAudioForking_pb2 as webex_pb2
import main


class TestMain(unittest.TestCase):
    """Test suite for Webex middleware JWT validation and streaming servicer."""

    def test_extract_token_bearer(self) -> None:
        """Tests extracting token with Bearer prefix."""
        auth_header = "Bearer token123"
        token = main.extract_token(auth_header)
        self.assertEqual(token, "token123")

    def test_extract_token_raw(self) -> None:
        """Tests extracting token without Bearer prefix."""
        auth_header = "raw_token"
        token = main.extract_token(auth_header)
        self.assertEqual(token, "raw_token")

    @patch("main.jwt.get_unverified_header")
    @patch("main.jwt.decode")
    @patch.object(main.JWTAuthorizationInterceptor, "fetch_public_keys")
    def test_validate_jwt_token_invalid_issuer(
        self,
        mock_fetch_keys: MagicMock,
        mock_jwt_decode: MagicMock,
        mock_get_header: MagicMock,
    ) -> None:
        """Tests token rejection when issuer is not in allowed list."""
        mock_jwt_decode.return_value = {"iss": "https://invalid-issuer.com"}
        interceptor = main.JWTAuthorizationInterceptor()
        is_valid, reason = interceptor.validate_jwt_token("dummy_token")
        self.assertFalse(is_valid)
        self.assertIn("Invalid issuer", reason)

    @patch("main.jwt.get_unverified_header")
    @patch("main.jwt.decode")
    @patch.object(main.JWTAuthorizationInterceptor, "fetch_public_keys")
    def test_validate_jwt_token_algorithm_mismatch(
        self,
        mock_fetch_keys: MagicMock,
        mock_jwt_decode: MagicMock,
        mock_get_header: MagicMock,
    ) -> None:
        """Tests token rejection when key algorithm doesn't match."""
        mock_get_header.return_value = {"kid": "key123", "alg": "RS256"}
        mock_jwt_decode.side_effect = [
            {"iss": "https://idbrokerbts.webex.com/idb"},
            None,
        ]
        mock_fetch_keys.return_value = {"keys": [{"kid": "key123", "alg": "RS512"}]}
        interceptor = main.JWTAuthorizationInterceptor()
        is_valid, reason = interceptor.validate_jwt_token("dummy_token")
        self.assertFalse(is_valid)
        self.assertIn("RSA key not found in matching JWKs", reason)

    @patch("main.jwt.get_unverified_header")
    @patch("main.jwt.decode")
    @patch.object(main.JWTAuthorizationInterceptor, "fetch_public_keys")
    @patch("main.RSAAlgorithm.from_jwk")
    def test_validate_jwt_token_valid_issuer_env(
        self,
        mock_from_jwk: MagicMock,
        mock_fetch_keys: MagicMock,
        mock_jwt_decode: MagicMock,
        mock_get_header: MagicMock,
    ) -> None:
        """Tests successful token validation with configured environment values."""
        mock_get_header.return_value = {"kid": "key123", "alg": "RS256"}
        mock_jwt_decode.side_effect = [
            {"iss": "https://custom-issuer.com"},
            {
                "iss": "https://custom-issuer.com",
                "aud": "dummy-aud",
                "sub": "dummy-sub",
                "jti": "dummy-jti",
                "com.cisco.datasource.url": "https://custom-datasource.com",
                "com.cisco.datasource.schema.uuid": "custom-uuid",
            },
        ]
        mock_fetch_keys.return_value = {
            "keys": [{"kid": "key123", "alg": "RS256"}]
        }
        mock_from_jwk.return_value = "dummy-rsa-key"

        interceptor = main.JWTAuthorizationInterceptor(
            list_valid_issuers=["https://custom-issuer.com"],
            valid_datasource_url="https://custom-datasource.com",
            valid_datasource_schema_uuid="custom-uuid",
        )
        is_valid, reason = interceptor.validate_jwt_token("dummy_token")
        self.assertTrue(is_valid, reason)
        self.assertEqual(reason, "Valid")

    @patch("main.dialogflow.ConversationsClient")
    @patch("main.dialogflow.ParticipantsClient")
    def test_audio_forking_servicer_no_requests(
        self, mock_parts_client: MagicMock, mock_convs_client: MagicMock
    ) -> None:
        """Tests empty request stream handling."""
        mock_convs = MagicMock()
        mock_convs_client.return_value = mock_convs
        mock_parts = MagicMock()
        mock_parts_client.return_value = mock_parts

        servicer = main.AudioForkingServicer()

        request_iterator = iter([])
        context = MagicMock()
        context.invocation_metadata.return_value = [("trackingid", "tracking123")]

        responses = list(
            servicer.StreamConversationAudio(request_iterator, context)
        )

        self.assertEqual(len(responses), 1)
        self.assertEqual(responses[0].status_message, "NO_AUDIO")

    @patch("main.dialogflow.ConversationsClient")
    @patch("main.dialogflow.ParticipantsClient")
    def test_audio_forking_servicer_with_requests(
        self,
        mock_parts_client: MagicMock,
        mock_convs_client: MagicMock,
    ) -> None:
        """Tests streaming audio chunks to Dialogflow."""
        mock_convs = MagicMock()
        mock_convs_client.return_value = mock_convs
        mock_parts = MagicMock()
        mock_parts_client.return_value = mock_parts

        mock_conversation = MagicMock()
        mock_conversation.name = "projects/dummy/conversations/123"
        mock_convs.create_conversation.return_value = mock_conversation

        mock_participant = MagicMock()
        mock_participant.name = (
            "projects/dummy/conversations/123/participants/456"
        )
        mock_parts.create_participant.return_value = mock_participant

        mock_response = MagicMock()
        mock_response.recognition_result.transcript = "hello world"
        mock_response.recognition_result.is_final = True
        mock_parts.bidi_streaming_analyze_content.return_value = [mock_response]

        servicer = main.AudioForkingServicer()

        req = webex_pb2.ConversationAudioForkingRequest(
            conversation_id="call-123",
            audio=webex_pb2.AudioStream(
                audio_data=b"1234", sample_rate_hertz=8000
            ),
        )
        request_iterator = iter([req])
        context = MagicMock()
        context.invocation_metadata.return_value = [("trackingid", "tracking-123")]

        responses = list(
            servicer.StreamConversationAudio(request_iterator, context)
        )

        self.assertEqual(len(responses), 1)
        self.assertEqual(responses[0].status_message, "SUCCESS")

        mock_convs.create_conversation.assert_called_once()
        mock_parts.create_participant.assert_called_once()
        mock_parts.bidi_streaming_analyze_content.assert_called_once()

    @patch("main.dialogflow.ConversationsClient")
    @patch("main.dialogflow.ParticipantsClient")
    def test_audio_forking_servicer_shared_conversation(
        self,
        mock_parts_client: MagicMock,
        mock_convs_client: MagicMock,
    ) -> None:
        """Tests that two audio streams with different roles share the same conversation."""
        mock_convs = MagicMock()
        mock_convs_client.return_value = mock_convs
        mock_parts = MagicMock()
        mock_parts_client.return_value = mock_parts

        mock_conversation = MagicMock()
        mock_conversation.name = "projects/dummy/conversations/123"
        mock_convs.create_conversation.return_value = mock_conversation

        mock_participant = MagicMock()
        mock_participant.name = (
            "projects/dummy/conversations/123/participants/456"
        )
        mock_parts.create_participant.return_value = mock_participant

        mock_response = MagicMock()
        mock_response.recognition_result.transcript = "hello world"
        mock_response.recognition_result.is_final = True
        mock_parts.bidi_streaming_analyze_content.return_value = [mock_response]

        servicer = main.AudioForkingServicer()

        req1 = webex_pb2.ConversationAudioForkingRequest(
            conversation_id="call-123",
            audio=webex_pb2.AudioStream(
                audio_data=b"1234", sample_rate_hertz=8000, role=1
            ),
        )

        req2 = webex_pb2.ConversationAudioForkingRequest(
            conversation_id="call-123",
            audio=webex_pb2.AudioStream(
                audio_data=b"5678", sample_rate_hertz=8000, role=2
            ),
        )

        context = MagicMock()
        context.invocation_metadata.return_value = [("trackingid", "tracking-123")]

        responses1 = list(
            servicer.StreamConversationAudio(iter([req1]), context)
        )
        self.assertEqual(len(responses1), 1)
        self.assertEqual(responses1[0].status_message, "SUCCESS")

        responses2 = list(
            servicer.StreamConversationAudio(iter([req2]), context)
        )
        self.assertEqual(len(responses2), 1)
        self.assertEqual(responses2[0].status_message, "SUCCESS")

        self.assertEqual(mock_convs.create_conversation.call_count, 1)

    @patch("main.dialogflow.ConversationsClient")
    @patch("main.dialogflow.ParticipantsClient")
    def test_audio_forking_servicer_already_exists_completed(
        self, mock_parts_client: MagicMock, mock_convs_client: MagicMock
    ) -> None:
        """Tests that a completed conversation is renewed with a suffix when already exists is returned."""
        mock_convs = MagicMock()
        mock_convs_client.return_value = mock_convs
        mock_parts = MagicMock()
        mock_parts_client.return_value = mock_parts

        from google.api_core.exceptions import AlreadyExists

        mock_convs.create_conversation.side_effect = [
            AlreadyExists("Already exists"),
            MagicMock(name="projects/dummy/conversations/CID-call-123-suffix"),
        ]

        mock_existing = MagicMock()
        mock_existing.lifecycle_state = (
            main.dialogflow.Conversation.LifecycleState.COMPLETED
        )
        mock_convs.get_conversation.return_value = mock_existing

        mock_response = MagicMock()
        mock_response.recognition_result = None
        mock_parts.bidi_streaming_analyze_content.return_value = [mock_response]

        with patch("time.time", return_value=1700000000.123):
            servicer = main.AudioForkingServicer()

            req = webex_pb2.ConversationAudioForkingRequest(
                conversation_id="call-123",
                audio=webex_pb2.AudioStream(
                    audio_data=b"1234", sample_rate_hertz=8000
                ),
            )
            context = MagicMock()
            context.invocation_metadata.return_value = [
                ("trackingid", "tracking-123")
            ]

            responses = list(servicer.StreamConversationAudio(iter([req]), context))
            self.assertEqual(len(responses), 1)
            self.assertEqual(responses[0].status_message, "SUCCESS")

            self.assertEqual(mock_convs.create_conversation.call_count, 2)

    @patch("main.requests.get")
    def test_fetch_public_keys_network_error_uses_stale_cache(
        self, mock_get: MagicMock
    ) -> None:
        """Tests that stale cached JWK keys are returned if network fetch fails."""
        interceptor = main.JWTAuthorizationInterceptor()
        issuer = "https://test-issuer.com"

        interceptor.jwk_cache[issuer] = {
            "keys": {"keys": [{"kid": "old_key"}]},
            "expiration_at": 0,
        }

        mock_get.return_value = MagicMock(status_code=429)
        keys = interceptor.fetch_public_keys(issuer)
        self.assertEqual(keys, {"keys": [{"kid": "old_key"}]})

        mock_get.side_effect = Exception("Connection error")
        keys2 = interceptor.fetch_public_keys(issuer)
        self.assertEqual(keys2, {"keys": [{"kid": "old_key"}]})

    @patch("main.dialogflow.ConversationsClient")
    @patch("main.dialogflow.ParticipantsClient")
    def test_regional_endpoint_selection(
        self, mock_parts: MagicMock, mock_convs: MagicMock
    ) -> None:
        """Tests regional endpoint selection based on CONVERSATION_PROFILE_ID."""
        with patch.dict(
            os.environ,
            {
                "CONVERSATION_PROFILE_ID": "projects/my-p/locations/us-central1/conversationProfiles/my-cp"
            },
        ):
            servicer = main.AudioForkingServicer()
            self.assertEqual(servicer.region, "us-central1")
            self.assertEqual(
                servicer.api_endpoint, "us-central1-dialogflow.googleapis.com"
            )

        with patch.dict(
            os.environ,
            {
                "CONVERSATION_PROFILE_ID": "",
                "DIALOGFLOW_LOCATION": "us-east1",
            },
        ):
            servicer = main.AudioForkingServicer()
            self.assertEqual(servicer.region, "us-east1")
            self.assertEqual(
                servicer.api_endpoint, "us-east1-dialogflow.googleapis.com"
            )


if __name__ == "__main__":
    unittest.main()
