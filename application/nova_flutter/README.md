# NOVA Recon X — Flutter workstation

The Flutter client provides a responsive desktop and mobile interface for the NOVA Recon X FastAPI service.

## Implemented interface

- Responsive dark workstation shell with desktop sidebar and mobile navigation.
- Overview with live API health status and session-level assessment metrics.
- Authorized assessment launch with explicit authorization confirmation and reference.
- Assessment result detail and retrieval by assessment ID.
- Findings view with severity filters and text search.
- API connection settings.
- API key remains in application memory only; it is not persisted to device storage.
- API endpoint URL is stored locally using SharedPreferences.

## Requirements

- Flutter stable (Dart SDK 3.5 or newer).
- Windows 10/11 for desktop development.
- Android SDK for Android builds.
- NOVA Recon X Python API running separately.

## Generate native platform projects

The repository originally contained only the Dart UI foundation. Generate the Windows and Android runner projects from this directory:

```powershell
cd application/nova_flutter
flutter create --platforms=windows,android --org com.novareconx .
flutter pub get
dart format lib
flutter analyze
```

Then run the desktop client:

```powershell
flutter run -d windows
```

Or build a Windows release:

```powershell
flutter build windows --release
```

For Android:

```powershell
flutter devices
flutter run -d <device-id>
flutter build apk --release
```

## Connect to the Python API

Start the backend from the repository root:

```powershell
$env:NOVA_API_KEY = "replace-with-a-long-random-key"
.\.venv\Scripts\python.exe -m uvicorn api.main:app --host 127.0.0.1 --port 8000
```

In the app's Connection page:

- Windows desktop: `http://127.0.0.1:8000`
- Android: use an API address reachable from the device. For a physical device, the API must be reachable over the network and should be exposed through HTTPS; do not expose the development API directly to the public internet.

Enter the same `NOVA_API_KEY` value used by the backend. The API key is held in memory only and must be entered again after restarting the app.

## Backend integration boundaries

The current backend exposes:
- `GET /api/health`
- `POST /api/assessments`
- `GET /api/assessments/{assessment_id}`

It does not currently expose an assessment-list endpoint, so the Assessments page displays results loaded during the current app session and supports retrieval by ID. The assessment endpoint returns a result after execution; it does not stream per-check progress. The UI therefore shows request activity, not fabricated live scanner stages.

## Current scope

This is the first functional UI integration layer. Native Windows/Android runner folders must be generated with Flutter on a machine with the Flutter SDK before platform builds can run. No backend behavior or database schema is changed by this client.
