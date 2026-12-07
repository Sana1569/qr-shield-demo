# QR Shield: malicious QR content detection demo

A static web demo for the MS thesis *Malicious QR Code Threat Detection* (Sana Waheed).
It shows a Vision Transformer that classifies text encoded as QR images into 9 classes:
Benign, FTP-BruteForce, DoS-GoldenEye, DDoS-HOIC, DoS-Hulk, DDoS-LOIC-UDP, Infiltration,
SQL Injection and XSS.

The model runs in the Hugging Face Space
[sanawaheed0987/vit_9classes](https://huggingface.co/spaces/sanawaheed0987/vit_9classes).
This site has no server code: the browser calls the Space's public Gradio API directly.

> **Research prototype.** All brands, accounts and websites in the scenarios are fictional
> (domains use the reserved `.example` TLD), and every form uses made-up data.

## Use cases

| Scenario | QR content | Attack shown | Model classes |
|---|---|---|---|
| Bank payment QR | Payment string (modelled on Raast P2M fields) | SQL injection in merchant or reference | SQL Injection |
| Canteen table ordering | Ordering URL | Stored XSS in the order note | XSS |
| Event ticket gate | `TKT:` record | SQL injection in event ID; DDoS on the ticketing server | SQL Injection, DDoS-HOIC, DDoS-LOIC-UDP |
| Advertisement poster | Campaign URL | Reflected XSS in a URL parameter; DoS on the landing server | XSS, DoS-Hulk, DoS-GoldenEye |
| IoT device pairing | `DEV:` record and Wi-Fi QR | Injection in device ID or Wi-Fi name; brute force and intrusion on the device | SQL Injection, XSS, FTP-BruteForce, Infiltration |
| Utility store product info | Product URL | SQL injection in product ID | SQL Injection |
| Attendance terminal | `EMP:` record | SQL injection authentication bypass | SQL Injection |
| Scan any QR | Anything | Any SQLi or XSS payload | SQL Injection, XSS |

## Pages

| Page | Purpose |
|---|---|
| `index.html` | Overview, method figure, interactive demonstration by use case, use-case table, limitations |
| `live.html` | Live scanner: continuous camera scanning on a phone, automatic classification, session history, and a sheet of test codes to scan from a second screen |

For a live demonstration, open `live.html` on a laptop, scan its "Open on a phone" code with the phone, then point the phone at the test codes on the laptop screen.

## How it works

1. **QR code:** pick a genuine or malicious preset, type content, scan with the camera, or
   upload a picture. Codes are generated with `qrcode-generator` and read with `jsQR`.
2. **Field extraction:** the content is split the way the receiving system would read it
   (URL parameters, payment fields, `KEY=value` records, Wi-Fi fields). Only user-controlled
   fields are sent to the model.
3. **Classification:** each field goes to `/classify_payload`; the page shows the verdict,
   class probabilities and the QR image the model classified.
4. **Explanation:** *Explain this prediction* calls `/explain_payload` (HiResCAM and occlusion).
5. **Server-side monitor:** for ticket, advertisement and IoT scenarios, flow records in
   CSE-CIC-IDS2018 format go to `/classify_flows`. The built-in samples in `flows.js` are
   **synthetic placeholders**; replace them with real rows from the CIC-IDS2018 test split.

## Files

| File | Purpose |
|---|---|
| `index.html` | Page layout |
| `styles.css` | Styling |
| `app.js` | API calls, QR parsing, camera and upload scanning, results |
| `live.html`, `live.css`, `live.js` | Live scanner page (reuses `app.js`) |
| `scenarios.js` | Scenario definitions and QR presets |
| `flows.js` | Synthetic flow samples for the server-side monitor |

To point the site at another Space, change `SPACE_ID` and `SPACE_URL` at the top of `app.js`.

## Known limitations of the current model

- No benign class for web text: every web field is labelled SQL Injection or XSS.
- SQL injection and XSS are separated mainly by QR code size, so short SQL injection is often
  labelled XSS. A retrained model is in progress.
- Confidence scores are not calibrated.
- Phishing links are out of scope.
- The Space sleeps when unused; the first request after a pause can take one to two minutes.
