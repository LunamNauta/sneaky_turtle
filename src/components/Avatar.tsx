/**
 * @file Avatar.tsx
 * @brief Round avatar with initials, an optional online dot and a group variant.
 */
import { hash, initials } from '../lib/format';
import { avatarTones } from '../theme/palette';
import { Icon } from './Icon';

interface AvatarProps {
  name: string;
  size?: number;
  /** undefined = no presence dot. */
  online?: boolean;
  group?: boolean;
}

export function Avatar({ name, size = 44, online, group }: AvatarProps) {
  const tone = avatarTones[hash(name) % avatarTones.length];
  return (
    <span className="avatar" style={{ width: size, height: size, background: tone, fontSize: size * 0.38 }}>
      {group ? <Icon name="users" size={size * 0.5} /> : initials(name)}
      {online !== undefined && <span className={`presence ${online ? 'on' : ''}`} />}
    </span>
  );
}
