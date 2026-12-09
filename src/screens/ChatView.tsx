/**
 * @file ChatView.tsx
 * @brief One open conversation: header, message list, composer (Usecase-001 steps 5-9).
 */
import { Fragment, useEffect, useLayoutEffect, useRef, useState } from 'react';

import { Avatar } from '../components/Avatar';
import { Icon } from '../components/Icon';
import { StatusTicks } from '../components/StatusTicks';
import { describePresence, formatDay, formatTime, sameDay } from '../lib/format';
import { isMobile } from '../lib/platform';
import { useApp } from '../store/useApp';

/** Must match MAX_MESSAGE_CHARS in the Rust backend. */
const MAX_CHARS = 4000;
/** Show the character counter only when the limit is getting close. */
const COUNTER_FROM = 3500;

export function ChatView() {
  const activeId = useApp((s) => s.activeId) ?? '';
  const conversations = useApp((s) => s.conversations);
  const contacts = useApp((s) => s.contacts);
  const list = useApp((s) => s.messages[activeId]) ?? [];
  const openConversation = useApp((s) => s.openConversation);
  const sendMessage = useApp((s) => s.sendMessage);
  const resend = useApp((s) => s.resend);
  const openModal = useApp((s) => s.openModal);

  const [text, setText] = useState('');
  const [sending, setSending] = useState(false);
  const bottomRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLTextAreaElement>(null);

  const conv = conversations.find((c) => c.id === activeId);
  const isGroup = activeId.startsWith('grp:');
  const peerId = activeId.startsWith('dm:') ? activeId.slice(3) : null;
  const contact = peerId ? contacts.find((c) => c.peerId === peerId) : undefined;

  const title = conv?.title ?? contact?.displayName ?? 'Conversation';
  const online = isGroup ? undefined : contact?.online ?? conv?.online ?? false;
  const canSend = isGroup ? conv?.active ?? true : contact?.state === 'accepted';
  const subtitle = isGroup ? `${conv?.memberCount ?? 0} members` : describePresence(online ?? false, contact?.path ?? conv?.path);

  // Characters, not UTF-16 units: the backend counts Unicode characters.
  const length = text.length > COUNTER_FROM ? Array.from(text).length : text.length;
  const tooLong = length > MAX_CHARS;

  // New conversation -> empty composer.
  useEffect(() => setText(''), [activeId]);

  // Keep the newest message in view.
  useLayoutEffect(() => {
    bottomRef.current?.scrollIntoView({ block: 'end' });
  }, [list.length, activeId]);

  // Grow the textarea with its content (up to a limit).
  useLayoutEffect(() => {
    const el = inputRef.current;
    if (!el) return;
    el.style.height = 'auto';
    el.style.height = `${Math.min(el.scrollHeight, 160)}px`;
  }, [text]);

  const submit = async () => {
    if (!text.trim() || sending || tooLong) return;
    setSending(true);
    if (await sendMessage(text)) setText('');
    setSending(false);
    inputRef.current?.focus();
  };

  const openInfo = () => {
    if (isGroup && conv?.groupId) openModal({ kind: 'group-info', groupId: conv.groupId });
    else if (peerId) openModal({ kind: 'contact-info', peerId });
  };

  return (
    <div className="chat">
      <header className="chat-head">
        <button className="icon-btn only-mobile" onClick={() => openConversation(null)} aria-label="Back">
          <Icon name="back" />
        </button>
        <button className="chat-title" onClick={openInfo}>
          <Avatar name={title} size={40} group={isGroup} online={online} />
          <span>
            <strong>{title}</strong>
            <small>{subtitle}</small>
          </span>
        </button>
        <button className="icon-btn" onClick={openInfo} aria-label="Details">
          <Icon name="info" />
        </button>
      </header>

      <div className="chat-body">
        <div className="chat-scroll">
          {list.length === 0 && <p className="chat-empty">No messages yet. Say hello!</p>}

          {list.map((m, i) => {
            const prev = list[i - 1];
            const newDay = !prev || !sameDay(prev.ts, m.ts);
            const showName = isGroup && !m.outgoing && (newDay || prev.sender !== m.sender);
            return (
              <Fragment key={m.id}>
                {newDay && (
                  <div className="day-sep">
                    <span>{formatDay(m.ts)}</span>
                  </div>
                )}
                <div className={`msg ${m.outgoing ? 'out' : 'in'}`}>
                  <div className="bubble">
                    {showName && <span className="msg-author">{m.senderName}</span>}
                    <p>{m.body}</p>
                    <span className="msg-meta">
                      <time>{formatTime(m.ts)}</time>
                      {m.outgoing && m.delivery && m.status !== 'failed' && (
                        <span
                          className="delivery-count"
                          title={`Delivered to ${m.delivery.delivered} of ${m.delivery.total} · read by ${m.delivery.read}`}
                        >
                          {m.delivery.read > 0 ? `${m.delivery.read}/${m.delivery.total} read` : `${m.delivery.delivered}/${m.delivery.total}`}
                        </span>
                      )}
                      {m.outgoing && <StatusTicks status={m.status} />}
                    </span>
                  </div>
                  {m.status === 'failed' && (
                    <button className="retry" onClick={() => resend(m.id)}>
                      <Icon name="retry" size={14} /> Not sent · Retry
                    </button>
                  )}
                </div>
              </Fragment>
            );
          })}
          <div ref={bottomRef} />
        </div>
      </div>

      {canSend ? (
        <footer className="composer">
          <textarea
            ref={inputRef}
            className="input"
            rows={1}
            value={text}
            placeholder="Write a message"
            onChange={(e) => setText(e.target.value)}
            onKeyDown={(e) => {
              // Desktop: Enter sends, Shift+Enter inserts a new line. Phones: Enter is a new line.
              if (e.key === 'Enter' && !e.shiftKey && !isMobile) {
                e.preventDefault();
                void submit();
              }
            }}
          />
          {length >= COUNTER_FROM && (
            <span className={`counter ${tooLong ? 'over' : ''}`}>
              {length}/{MAX_CHARS}
            </span>
          )}
          <button
            className="send-btn"
            onClick={submit}
            disabled={!text.trim() || sending || tooLong}
            aria-label="Send"
          >
            <Icon name="send" size={20} />
          </button>
        </footer>
      ) : (
        <footer className="composer-note">
          {isGroup
            ? 'You are no longer a member of this group.'
            : 'You can message this contact once they accept your request.'}
        </footer>
      )}
    </div>
  );
}
