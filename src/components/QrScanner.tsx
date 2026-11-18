/**
 * @file QrScanner.tsx
 * @brief Reads a QR code with the camera.
 *
 *  - Android/iOS : native scanner from `tauri-plugin-barcode-scanner`. It draws the camera
 *                  BEHIND the webview ("windowed" mode), so while it runs we add the
 *                  `is-scanning` class to <html>; the CSS then makes every background
 *                  transparent and shows only `.scan-overlay`.
 *  - Desktop     : webcam through getUserMedia + jsQR, plus "choose an image" as fallback.
 */
import jsQR from 'jsqr';
import { useEffect, useRef, useState } from 'react';

import { errorText } from '../api/commands';
import { decodeQrFromFile } from '../lib/qr';
import { isMobile } from '../lib/platform';
import { Icon } from './Icon';

interface QrScannerProps {
  /** Called once with the decoded text. */
  onResult: (text: string) => void;
  /** Called with a user-presentable message when scanning is impossible. */
  onError: (message: string) => void;
  /** Mobile only: user pressed "Cancel" on the camera overlay. */
  onCancel: () => void;
}

export function QrScanner(props: QrScannerProps) {
  return isMobile ? <NativeScanner {...props} /> : <WebcamScanner {...props} />;
}

// ------------------------------------------------------------------ mobile

function NativeScanner({ onResult, onError, onCancel }: QrScannerProps) {
  useEffect(() => {
    let cancelled = false;
    document.documentElement.classList.add('is-scanning');

    (async () => {
      try {
        // Loaded lazily: the plugin only exists on mobile builds.
        const scanner = await import('@tauri-apps/plugin-barcode-scanner');
        let permission = await scanner.checkPermissions();
        if (permission !== 'granted') permission = await scanner.requestPermissions();
        if (permission !== 'granted') {
          onError('Camera permission was denied. Allow it in system settings or paste the code instead.');
          return;
        }
        const result = await scanner.scan({ windowed: true, formats: [scanner.Format.QRCode] });
        if (!cancelled) onResult(result.content);
      } catch (error) {
        if (!cancelled) onError(errorText(error));
      }
    })();

    return () => {
      cancelled = true;
      document.documentElement.classList.remove('is-scanning');
      import('@tauri-apps/plugin-barcode-scanner').then((m) => m.cancel()).catch(() => {});
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  return (
    <div className="scan-overlay">
      <div className="scan-frame" />
      <p>Point the camera at your contact's QR code</p>
      <button className="btn btn-primary" onClick={onCancel}>
        Cancel
      </button>
    </div>
  );
}

// ------------------------------------------------------------------ desktop

function WebcamScanner({ onResult, onError }: QrScannerProps) {
  const videoRef = useRef<HTMLVideoElement>(null);
  const [cameraReady, setCameraReady] = useState(false);

  useEffect(() => {
    let stopped = false;
    let frame = 0;
    let stream: MediaStream | null = null;
    const canvas = document.createElement('canvas');
    const ctx = canvas.getContext('2d', { willReadFrequently: true });

    (async () => {
      try {
        stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: 'environment' } });
        const video = videoRef.current;
        if (!video || stopped) return;
        video.srcObject = stream;
        await video.play();
        setCameraReady(true);

        // Scan frames until something decodes.
        const tick = () => {
          if (stopped || !ctx) return;
          if (video.readyState === video.HAVE_ENOUGH_DATA) {
            canvas.width = video.videoWidth;
            canvas.height = video.videoHeight;
            ctx.drawImage(video, 0, 0);
            const image = ctx.getImageData(0, 0, canvas.width, canvas.height);
            const hit = jsQR(image.data, image.width, image.height);
            if (hit?.data) {
              onResult(hit.data);
              return;
            }
          }
          frame = requestAnimationFrame(tick);
        };
        tick();
      } catch {
        onError('No camera available. Paste the contact code or choose a picture of the QR code.');
      }
    })();

    return () => {
      stopped = true;
      cancelAnimationFrame(frame);
      stream?.getTracks().forEach((t) => t.stop());
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const onFile = async (file: File | undefined) => {
    if (!file) return;
    try {
      const text = await decodeQrFromFile(file);
      if (text) onResult(text);
      else onError('No QR code found in that picture.');
    } catch {
      onError('That file could not be read as a picture.');
    }
  };

  return (
    <div className="webcam">
      <div className="webcam-view">
        <video ref={videoRef} muted playsInline />
        {!cameraReady && (
          <div className="webcam-wait">
            <Icon name="camera" size={28} />
            <span>Waiting for camera…</span>
          </div>
        )}
        <div className="scan-frame" />
      </div>
      <label className="btn btn-ghost">
        <Icon name="image" size={18} /> Choose a picture instead
        <input type="file" accept="image/*" hidden onChange={(e) => onFile(e.target.files?.[0])} />
      </label>
    </div>
  );
}
