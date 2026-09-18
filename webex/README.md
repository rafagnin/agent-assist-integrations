# Webex Audio Forking Middleware

A lightweight Python-native gRPC service that intercepts bidirectional audio streams from Cisco Webex and pipes them directly into **Google Cloud Dialogflow Platform & Agent Assist** using the `BiDiStreamingAnalyzeContent` API.

This service adapts the [Cisco Webex Contact Center Provider Sample Code](https://github.com/CiscoDevNet/webex-contact-center-provider-sample-code) to integrate seamlessly with Google Cloud Agent Assist.

---

## Key Features

- **Bidirectional gRPC Audio Streaming**: Yields `ConversationAudioResponse` streams back to Webex.
- **Agent Assist Integrations**: Automatically pushes audio buffers into Google Cloud's conversational speech analytics using the `BiDiStreamingAnalyzeContent` API (supports up to 15-minute streaming sessions).
- **Valkey/Redis State Sharing**: Stores conversation state and participant mappings directly in Redis/Valkey, enabling horizontal scaling across serverless container instances (e.g., Cloud Run) without state fragmentation.
- **Configurable Conversation Completion Delay**: Implements a configurable completion timer to handle transient network disconnects or sequential stream terminations before ending the Dialogflow session.
- **Audio Chunking**: Buffers incoming audio and sends optimized chunks to Dialogflow to balance latency and network overhead.
- **Dynamic Encoding**: Maps Cisco `AudioEncoding` settings (Mu-Law, Linear16, A-Law) to Dialogflow configuration.
- **JWT Identity Validation**: Multi-issuer Cisco IDBroker trust-graph validations with caching and signature verification.

---

## Architecture Stack

- **Runtime**: Python 3.12+ Slim (Docker-ready).
- **Core Stubs**: Generated using `grpcio-tools` from Cisco `.proto` bindings. Uses `dialogflow_v2beta1` for BiDi API support.
- **Identity Frameworks**: `PyJWT`, `cryptography`, `requests`.

---

## Local Development Setup

### 1. Initialize Virtual Environment
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 2. Compile Proto Stubs (Optional)
Standard stubs are pre-compiled and included in the repository. If proto definitions are updated, recompile with:
```bash
python3 -m grpc_tools.protoc -I. --python_out=. --grpc_python_out=. conversationAudioForking.proto
python3 -m grpc_tools.protoc -I. --python_out=. --grpc_python_out=. com/cisco/wcc/ccai/media/v1/common/media_service_common.proto
```

### 3. Run Server
```bash
python3 main.py
```
*The server boots on port `8080` by default.*

---

## Environment Variables

| Variable | Description | Required | Default |
|---|---|---|---|
| `CONVERSATION_PROFILE_ID` | Full Dialogflow Conversation Profile resource path (e.g., `projects/<Project ID>/locations/<Location ID>/conversationProfiles/<Profile ID>`). | Yes | None |
| `GCP_PROJECT_ID` | Google Cloud Project ID. Extracted automatically from `CONVERSATION_PROFILE_ID` if provided as a full path. | Optional | Extracted from profile |
| `DIALOGFLOW_LOCATION` | Dialogflow region (e.g., `global`, `us-central1`). Extracted from profile if provided. | Optional | `global` |
| `REDISHOST` | Hostname of the Valkey/Redis instance for sharing conversation state. | Optional | None (uses local memory) |
| `REDISPORT` | Port of the Valkey/Redis instance. | Optional | `6379` |
| `VALID_ISSUERS` | Comma-separated list of valid Cisco IDBroker JWT issuers. | Optional | Standard Cisco Webex issuers |
| `DATASOURCE_URL` | Expected `com.cisco.datasource.url` JWT claim value. | Optional | None (skipped if not configured) |
| `DATASOURCE_SCHEMA_UUID` | Expected `com.cisco.datasource.schema.uuid` JWT claim value. | Optional | None (skipped if not configured) |
| `CONVERSATION_COMPLETION_DELAY_SECONDS` | Delay in seconds to wait before completing Dialogflow conversations. | Optional | `1.0` |
| `BYPASS_JWT_SIGNATURE_VERIFICATION` | Set to `true` to bypass signature checks (for testing environments only). | Optional | `false` |

---

## Testing

### Run Unit Test Suite
Execute the mock unit test suite:
```bash
python3 -m unittest tests/test_main.py
```

---

## Webex Spec Compliance

The gRPC server conforms to the **Cisco Webex Contact Center Partner Media Forking Specification**:
- **Non-blocking Fire & Forget Client Chunks**: Webex streams audio chunks asynchronously without awaiting synchronous per-chunk ACKs.
- **Single Completion End-Cap ACK**: The middleware replies `SUCCESS` once when the inbound stream completes.

