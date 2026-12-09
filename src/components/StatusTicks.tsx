/**
 * @file StatusTicks.tsx
 * @brief Delivery indicator next to the time of outgoing messages.
 *
 *  sending -> clock   sent -> one tick (left at a relay for an offline contact)
 *  delivered -> two ticks   read -> two accent ticks
 *  failed  -> alert
 */
import type { MessageStatus } from '../api/types';
import { Icon } from './Icon';

export function StatusTicks({ status }: { status: MessageStatus }) {
  switch (status) {
    case 'sending':
      return <Icon name="clock" size={14} className="tick sending" />;
    case 'sent':
      return (
        <span title="Sent. Your contact has not received it yet.">
          <Icon name="check" size={14} className="tick" />
        </span>
      );
    case 'delivered':
      return <Icon name="checkCheck" size={14} className="tick" />;
    case 'read':
      return <Icon name="checkCheck" size={14} className="tick read" />;
    case 'failed':
      return <Icon name="alert" size={14} className="tick failed" />;
    default:
      return null;
  }
}
