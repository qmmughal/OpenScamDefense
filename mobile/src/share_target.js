import { analyzeMobileQrPayload, analyzeMobileText, analyzeMobileUrl } from "./engine.js";

const FORBIDDEN_COVERT_SOURCES = new Set(["sms_inbox_dump", "call_log_dump", "contacts_dump"]);

/**
 * Process content explicitly shared by the user via Android Share Intent or iOS Share Extension.
 */
export function handleSharedPayload(shareEvent, localIntelDomains = []) {
  if (!shareEvent || typeof shareEvent !== "object") {
    throw new Error("Invalid share payload.");
  }
  const source = String(shareEvent.source || "user_share").toLowerCase();
  if (FORBIDDEN_COVERT_SOURCES.has(source)) {
    throw new Error("Covert background collection of SMS, calls, or contacts is strictly forbidden.");
  }
  if (!shareEvent.explicitUserShare) {
    throw new Error("Mobile analysis requires explicit user sharing or manual input.");
  }

  const kind = String(shareEvent.kind || "text").toLowerCase();
  if (kind === "url") {
    return { kind, result: analyzeMobileUrl(shareEvent.url || shareEvent.text || "", localIntelDomains) };
  }
  if (kind === "qr") {
    return { kind, result: analyzeMobileQrPayload(shareEvent.text || "", localIntelDomains) };
  }
  return { kind: "text", result: analyzeMobileText(shareEvent.text || "", localIntelDomains) };
}
