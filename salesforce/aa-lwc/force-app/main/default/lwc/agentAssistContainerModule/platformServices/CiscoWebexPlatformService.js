/**
 * Copyright 2026 Google LLC
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

import BasePlatformService from "./BasePlatformService";

export default class CiscoWebexPlatformService extends BasePlatformService {
  isTornDown = false;

  constructor(lwc, refs) {
    super(lwc, refs);
    this.handleConversationEndedForWebex =
      this.handleConversationEndedForWebex.bind(this);
  }

  async init() {
    // Set up Agent Assist UIM to work with Cisco Webex
    this.lwc.debugLog("initCiscoWebex called");

    const maxWaitSeconds = 30;
    let waitedSeconds = 0;

    // Wait for vendorCallKey or callIdentifier to be populated by wire
    let integrationKey = this.lwc.vendorCallKey || this.lwc.callIdentifier;
    while (
      !integrationKey &&
      waitedSeconds < maxWaitSeconds &&
      !this.isTornDown
    ) {
      this.lwc.debugLog(
        "Waiting for Salesforce Object conversation-id (vendorCallKey/callIdentifier) to load..."
      );
      await this.sleep(1000);
      waitedSeconds += 1;
      integrationKey = this.lwc.vendorCallKey || this.lwc.callIdentifier;
    }

    if (this.isTornDown) {
      this.lwc.debugLog(
        "CiscoWebexPlatformService initialized aborted: component was torn down."
      );
      return;
    }

    if (!integrationKey) {
      this.lwc.debugLog(
        `Webex integration key could not be found within ${maxWaitSeconds} seconds.`
      );
      return;
    }

    this.lwc.debugLog(`Webex integrationKey resolved: ${integrationKey}`);
    this.lwc.conversationName = `${this.lwc.projectLocationName}/conversations/CID-${integrationKey}`;
    this.lwc.debugLog(
      `Webex conversationName set: ${this.lwc.conversationName}`
    );

    this.listenToAgentAssistEventsForWebex();
  }

  teardown() {
    this.isTornDown = true;
    super.teardown();
  }

  sleep(ms) {
    return new Promise((resolve) => setTimeout(resolve, ms));
  }

  listenToAgentAssistEventsForWebex() {
    this.lwc.debugLog("listenToAgentAssistEventsForWebex called");

    addAgentAssistEventListener(
      "conversation-completed",
      this.handleConversationEndedForWebex,
      { namespace: this.lwc.recordId }
    );
  }

  handleConversationEndedForWebex() {
    // Generate a summary when a Webex conversation ends
    this.lwc.debugLog("handleConversationEndedForWebex called");
    this.lwc.triggerSummarization();
  }
}
