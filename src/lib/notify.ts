/**
 * @file notify.ts
 * @brief Best-effort system notifications for incoming messages (Usecase-001 step 7).
 */
import { isPermissionGranted, requestPermission, sendNotification } from '@tauri-apps/plugin-notification';

let allowed: boolean | null = null;

/** @brief Shows a notification; silently does nothing if the user denied permission. */
export async function notify(title: string, body: string): Promise<void> {
  try {
    if (allowed === null) {
      allowed = await isPermissionGranted();
      if (!allowed) allowed = (await requestPermission()) === 'granted';
    }
    if (allowed) {
      sendNotification({ title, body: body.length > 140 ? body.slice(0, 140) + '…' : body });
    }
  } catch {
    /* notifications are a nicety, never an error */
  }
}
