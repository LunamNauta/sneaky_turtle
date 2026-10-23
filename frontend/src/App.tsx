
import { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";

export default function App() {
  const [peerId, setPeerId] = useState("");
  const [running, setRunning] = useState(false);
  const [error, setError] = useState("");
  const [events, setEvents] = useState<string[]>([]);

  useEffect(() => {
    let cancelled = false;
    let unlisten: (() => void) | undefined;

    async function subscribe() {
      try {
        const stopListening = await listen<string>(
          "p2p-event",
          (event) => {
            setEvents((previous) => [
              event.payload,
              ...previous,
            ]);
          },
        );

        if (cancelled) {
          stopListening();
        } else {
          unlisten = stopListening;
        }
      } catch (err) {
        if (!cancelled) {
          setError(`Failed to subscribe to events: ${String(err)}`);
        }
      }
    }

    void subscribe();

    return () => {
      cancelled = true;
      unlisten?.();
    };
  }, []);

  async function startNode() {
    setError("");

    try {
      const id = await invoke<string>("start_p2p");
      setPeerId(id);
      setRunning(true);
    } catch (err) {
      setError(String(err));
    }
  }

  return (
    <main>
      <h1>Sneaky Turtle P2P</h1>

      <button
        onClick={startNode}
        disabled={running}
      >
        {running ? "P2P node running" : "Start P2P node"}
      </button>

      {peerId && (
        <section>
          <h2>Peer ID</h2>
          <code>{peerId}</code>
        </section>
      )}

      {error && (
        <p className="error" role="alert">
          {error}
        </p>
      )}

      <h2>Network events</h2>

      {events.length === 0 ? (
        <p className="empty">No network events yet.</p>
      ) : (
        <ul>
          {events.map((event, index) => (
            <li key={`${index}-${event}`}>{event}</li>
          ))}
        </ul>
      )}
    </main>
  );
}

