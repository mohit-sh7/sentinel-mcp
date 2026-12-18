export interface SseEvent {
  event: string;
  data: Record<string, unknown>;
}

export async function streamSse(
  url: string,
  token: string,
  body: Record<string, unknown>,
  onEvent: (evt: SseEvent) => void
): Promise<void> {
  const res = await fetch(url, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${token}`,
    },
    body: JSON.stringify(body),
  });

  if (!res.ok || !res.body) {
    const errText = await res.text().catch(() => res.statusText);
    throw new Error(`HTTP ${res.status}: ${errText}`);
  }

  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";

  while (true) {
    const { value, done } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });

    const frames = buffer.split("\n\n");
    buffer = frames.pop() ?? "";

    for (const frame of frames) {
      let eventName = "message";
      let dataLine = "";
      for (const line of frame.split("\n")) {
        if (line.startsWith("event:")) {
          eventName = line.slice(6).trim();
        } else if (line.startsWith("data:")) {
          dataLine += line.slice(5).trim();
        }
      }
      if (dataLine) {
        try {
          onEvent({ event: eventName, data: JSON.parse(dataLine) });
        } catch {
          onEvent({ event: eventName, data: { raw: dataLine } });
        }
      }
    }
  }
}

export function decodeJwtClaims(token: string): {
  tenant_id?: string;
  role?: string;
  sub?: string;
} {
  try {
    const parts = token.split(".");
    if (parts.length < 2) return {};
    const json = atob(parts[1].replace(/-/g, "+").replace(/_/g, "/"));
    return JSON.parse(json);
  } catch {
    return {};
  }
}
