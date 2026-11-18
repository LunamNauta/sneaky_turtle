/**
 * @file platform.ts
 * @brief Tiny platform helpers.
 */

/** True inside the Android/iOS builds (decides native QR scanner vs. webcam, Enter-to-send...). */
export const isMobile: boolean = /android|iphone|ipad|ipod/i.test(navigator.userAgent);
