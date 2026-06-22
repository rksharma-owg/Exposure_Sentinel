import { useEffect, useRef, useState } from "react";
import { useMutation } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { api } from "../api";
import { Bot, Loader2, Send } from "lucide-react";

type Msg = { role: "user" | "agent"; text: string; input_type?: string | null };

export default function AgentChat() {
  const [messages, setMessages] = useState<Msg[]>([
    {
      role: "agent",
      text: "Hi. I'm Exposure Sentinel. Tell me what you'd like to do — for example: 'Check our company for exposed credentials.'",
    },
  ]);
  const [input, setInput] = useState("");
  const endRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    endRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [messages]);

  const send = useMutation({
    mutationFn: (msg: string) =>
      api.post("/api/v1/agent/chat", { message: msg }).then((r) => r.data),
    onSuccess: (data) => {
      setMessages((m) => [
        ...m,
        { role: "agent", text: data.reply, input_type: data.input_type },
      ]);
    },
    onError: (e: any) => {
      setMessages((m) => [
        ...m,
        { role: "agent", text: `Error: ${e?.message || "request failed"}` },
      ]);
    },
  });

  const submit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!input.trim() || send.isPending) return;
    setMessages((m) => [...m, { role: "user", text: input }]);
    send.mutate(input);
    setInput("");
  };

  return (
    <div className="max-w-3xl mx-auto space-y-4">
      <header>
        <h1 className="text-2xl font-semibold flex items-center gap-2">
          <Bot className="w-6 h-6 text-sentinel-600" /> Sentinel Agent
        </h1>
        <p className="text-slate-600 text-sm">
          Conversational onboarding & scan trigger. The agent will never ask
          you to paste secrets into the chat.
        </p>
      </header>

      <div className="card p-4 h-[60vh] overflow-y-auto space-y-3">
        {messages.map((m, i) => (
          <div
            key={i}
            className={`flex ${m.role === "user" ? "justify-end" : "justify-start"}`}
          >
            <div
              className={`max-w-[80%] rounded-lg px-3 py-2 text-sm ${
                m.role === "user"
                  ? "bg-sentinel-600 text-white"
                  : "bg-slate-100 text-slate-900"
              }`}
            >
              <div>{m.text}</div>
              {m.input_type === "api_key" && (
                <div className="mt-2 text-xs">
                  <Link to="/setup" className="underline">
                    Open secure API-key setup →
                  </Link>
                </div>
              )}
              {m.input_type === "domain" && (
                <div className="mt-2 text-xs">
                  <Link to="/domains" className="underline">
                    Add & verify a domain →
                  </Link>
                </div>
              )}
            </div>
          </div>
        ))}
        {send.isPending && (
          <div className="flex justify-start">
            <div className="bg-slate-100 rounded-lg px-3 py-2">
              <Loader2 className="w-4 h-4 animate-spin" />
            </div>
          </div>
        )}
        <div ref={endRef} />
      </div>

      <form onSubmit={submit} className="flex gap-2">
        <input
          className="input"
          placeholder="Type a message…"
          value={input}
          onChange={(e) => setInput(e.target.value)}
        />
        <button type="submit" className="btn-primary" disabled={send.isPending}>
          <Send className="w-4 h-4" /> Send
        </button>
      </form>
    </div>
  );
}
