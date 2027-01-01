/**
 * Start-up handshake for the passkey channel, as synchronous `document` CustomEvents with a
 * string detail (strings cross worlds in Chrome and Firefox; objects would need `cloneInto`).
 * Both scripts run at `document_start`, before any page script, in unspecified order; whichever
 * comes second completes the exchange.
 */
import { isRequestId, randomId } from "@/lib/request-id";
import { CHANNEL_EVENT, HELLO_EVENT } from "./page-messages";

/** Isolated side: makes the channel id and hands it to the page-world script. */
export function announceChannel(doc: Document): string {
  const id = randomId();
  const announce = () => doc.dispatchEvent(new CustomEvent(CHANNEL_EVENT, { detail: id }));
  const onHello = () => {
    doc.removeEventListener(HELLO_EVENT, onHello);
    announce();
  };
  doc.addEventListener(HELLO_EVENT, onHello);
  announce();
  return id;
}

/** Page-world side: accepts the first id only; later (page-made) announcements are ignored. */
export function receiveChannel(doc: Document): () => string | null {
  let id: string | null = null;
  const onChannel = (e: Event) => {
    const detail = (e as CustomEvent<unknown>).detail;
    if (id !== null || !isRequestId(detail)) return;
    id = detail;
    doc.removeEventListener(CHANNEL_EVENT, onChannel);
  };
  doc.addEventListener(CHANNEL_EVENT, onChannel);
  doc.dispatchEvent(new CustomEvent(HELLO_EVENT));
  return () => id;
}
