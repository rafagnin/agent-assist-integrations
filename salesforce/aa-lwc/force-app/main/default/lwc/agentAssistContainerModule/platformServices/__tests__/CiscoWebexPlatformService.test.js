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

import CiscoWebexPlatformService from "../CiscoWebexPlatformService";
import {
  setupPlatformServiceTest,
  createMockLwcComponent,
  createMockRefs
} from "../testUtils";

describe("CiscoWebexPlatformService", () => {
  let mockLwc;
  let mockRefs;
  let ciscoWebexPlatformService;

  setupPlatformServiceTest();

  beforeEach(() => {
    jest.clearAllMocks();

    mockLwc = createMockLwcComponent();
    mockLwc.vendorCallKey = "call-12345";
    mockLwc.projectLocationName = "projects/test/locations/global";

    mockRefs = createMockRefs();

    ciscoWebexPlatformService = new CiscoWebexPlatformService(
      mockLwc,
      mockRefs
    );
  });

  afterEach(() => {
    ciscoWebexPlatformService.teardown();
  });

  describe("constructor", () => {
    it("initializes with lwc and refs parameters", () => {
      expect(ciscoWebexPlatformService.lwc).toBe(mockLwc);
      expect(ciscoWebexPlatformService.refs).toBe(mockRefs);
      expect(
        ciscoWebexPlatformService.handleConversationEndedForWebex
      ).toBeDefined();
    });
  });

  describe("init", () => {
    it("logs initCiscoWebex call and sets conversationName", async () => {
      await ciscoWebexPlatformService.init();

      expect(mockLwc.debugLog).toHaveBeenCalledWith("initCiscoWebex called");
      expect(mockLwc.conversationName).toBe(
        "projects/test/locations/global/conversations/CID-call-12345"
      );
    });

    it("registers agent assist event listeners for Webex", async () => {
      await ciscoWebexPlatformService.init();

      expect(global.addAgentAssistEventListener).toHaveBeenCalledWith(
        "conversation-completed",
        ciscoWebexPlatformService.handleConversationEndedForWebex,
        { namespace: mockLwc.recordId }
      );
    });

    it("aborts initialization if component is torn down while waiting", async () => {
      mockLwc.vendorCallKey = null;
      mockLwc.callIdentifier = null;

      jest
        .spyOn(ciscoWebexPlatformService, "sleep")
        .mockImplementation(async () => {
          ciscoWebexPlatformService.teardown();
        });

      await ciscoWebexPlatformService.init();

      expect(mockLwc.conversationName).toBeNull();
    });
  });

  describe("handleConversationEndedForWebex", () => {
    it("triggers summarization when conversation ends", () => {
      ciscoWebexPlatformService.handleConversationEndedForWebex();

      expect(mockLwc.debugLog).toHaveBeenCalledWith(
        "handleConversationEndedForWebex called"
      );
      expect(mockLwc.triggerSummarization).toHaveBeenCalled();
    });
  });

  describe("teardown", () => {
    it("sets isTornDown flag", () => {
      ciscoWebexPlatformService.teardown();

      expect(ciscoWebexPlatformService.isTornDown).toBe(true);
    });
  });
});
