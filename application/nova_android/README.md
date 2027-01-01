# NOVA Recon X — Native clients

This directory contains two native clients for the existing Python/FastAPI NOVA Recon X engine.

## Windows workstation — C++ / Dear ImGui

- Source: `application/nova_desktop`
- Dear ImGui docking branch with a custom charcoal/silver control-panel theme.
- Win32 + Direct3D 11 renderer; WinHTTP for API calls.
- CMake fetches Dear ImGui and nlohmann/json during the GitHub Actions build.
- Build output: `NOVAReconX.exe`.

## Android — Kotlin / Jetpack Compose / Gradle

- Source: `application/nova_android`
- Native Android UI with Material 3, dark workstation styling and bottom navigation.
- Gradle builds the debug APK.
- API key remains in memory only; API URL is saved in app preferences.

## GitHub Actions builds

The `.github/workflows/native-clients.yml` workflow builds both targets in the cloud:
- Windows x64 executable on `windows-latest`.
- Android APK on `ubuntu-latest` using Java 17 and Gradle.

Open the workflow's run page and download the two artifacts. No local C++/Android toolchain is required.

## Backend connection

The clients use the existing API:
- `GET /api/health`
- `POST /api/assessments` with `target`, `authorization_confirmed: true`, and `authorization_reference`.
- `GET /api/assessments/{assessment_id}`

The API requires `X-NOVA-API-Key`. Configure `NOVA_API_KEY` on the backend and enter the same value in the client.

Windows default: `http://127.0.0.1:8000`.

Android emulator default: `http://10.0.2.2:8000`. For a physical Android device, use an HTTPS endpoint reachable by that device. Do not expose the development API directly to the public internet.

## Important limitations

- Assessment execution is a synchronous API request; the UI shows request activity and does not invent per-check progress.
- The current API does not expose an assessment-list endpoint. The results view retrieves an assessment when its ID is supplied.
- This is an initial native implementation. CI compilation and artifact generation are the acceptance gate; visual and live API testing remain necessary after downloading the artifacts.
