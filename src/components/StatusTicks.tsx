/**
 * @file StatusTicks.tsx
 * @brief Delivery indicator next to the time of outgoing messages.
 *
 *  sending -> clock   sent -> one tick   delivered -> two ticks   read -> two accent ticks
 *  failed  -> alert
 */
import type { MessageStatus } from '../api/types';
import { Icon } from './Icon';

export function StatusTicks({ status }: { status: MessageStatus }) {
  switch (status) {
    case 'sending':
      return <Icon name="clock" size={14} className="tick sending" />;
    case 'sent':
      return <Icon name="check" size={14} className="tick" />;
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
