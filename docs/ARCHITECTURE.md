# NOVA Recon X Architecture

## Design principles
- Modular and independently testable security capabilities.
- Evidence-first findings.
- Explicit authorization and scope validation.
- Least privilege and secure local communication.
- Reproducible builds and auditable changes.

## Runtime boundaries
The Python core owns assessment logic and persistence.
Flutter is the user interface.
The API is the controlled communication boundary.

Android runtime integration will be designed and tested separately.
