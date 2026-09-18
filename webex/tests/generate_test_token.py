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

"""Helper to generate mock JWT tokens for local unit and integration testing."""

import os
import time
import jwt

VALID_ISSUER: str = "https://idbrokerbts.webex.com/idb"
VALID_DATASOURCE_SCHEMA_UUID: str = os.getenv(
    "DATASOURCE_SCHEMA_UUID", "sample-schema-uuid"
)
DATASOURCE_URL: str = os.getenv("DATASOURCE_URL", "https://example.com")


def create_valid_claims_token() -> str:
    """Creates a test JWT token containing expected claims for testing.

    Returns:
        Encoded JWT token string signed with dummy secret.
    """
    now = int(time.time())
    payload = {
        "iss": VALID_ISSUER,
        "iat": now,
        "exp": now + 3600,
        "aud": "dummy-aud",
        "sub": "dummy-sub",
        "jti": "dummy-jti",
        "com.cisco.datasource.url": DATASOURCE_URL,
        "com.cisco.datasource.schema.uuid": VALID_DATASOURCE_SCHEMA_UUID,
    }

    secret_key: str = os.getenv(
        "TEST_JWT_SECRET", "mock-test-secret-key-not-for-prod"
    )
    token = jwt.encode(payload, secret_key, algorithm="HS256")
    return token


if __name__ == "__main__":
    print(create_valid_claims_token())

