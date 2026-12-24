# How to Write an Adapter Spec (`specs-adapter`)

An adapter spec isolates an external boundary — database, filesystem, OS audio/GPU driver, network client, queue, or third-party SDK — translating between pure domain contracts and outside infrastructure without owning business decisions.

## When to Use `specs-adapter`
- Wrapping persistence, OS FFI (`WASAPI`, `DXGI`, `Win32`), HTTP/SDK clients, or local caches.
- Keeping storage/transport mechanics out of domain services and models.
- Contracting explicit failure translation (`Handles` -> `Raises`).

## Authoring Steps
1. **Own Only the Boundary Implementation:** List the adapter source and its tests in `Owns`; never claim ownership over domain models.
2. **Declare Allowed External Collaborators in `Depends on`:** Name the exact SDK, driver, or storage engine permitted, and block disallowed shortcuts in `Forbids`.
3. **Block Domain Decisions in `Must not`:** Adapters translate, persist, and retrieve — they never reorder user items, alter names, or decide business eligibility.
4. **Contract Failure Modes (`Handles`, `Raises`):** Specify how unavailability, timeouts, or corrupt payloads surface to callers.

## Canonical `.sdd` Example

```text
Spec: Trip Storage Adapter

Purpose:
  Persist and load trip records across local storage while translating I/O failures into domain-safe errors.

Owns:
  ./trip-storage.adapter.ts
  ./trip-storage.adapter.test.ts
  @TripStorageAdapter

Must:
  Write validated trip snapshots atomically, translating write-time storage unavailability into @TripStorageSaveFailedError.
  Restore previously saved trips on startup, translating read-time storage unavailability or malformed persisted JSON into @TripStorageRestoreFailedError.

Must not:
  Mutate place names or reorder itinerary days.
  Decide which itinerary items are visible to a traveler.

Depends on:
  @LocalStorageBackend

Handles:
  storage backend unavailable
  malformed persisted JSON payload

Raises:
  @TripStorageSaveFailedError
  @TripStorageRestoreFailedError

Done when:
  Atomic write, startup restore, zero place-name or day-order mutation, write-failure translation to @TripStorageSaveFailedError, and read-unavailable or malformed-JSON restore translation to @TripStorageRestoreFailedError pass checks.
```

## Verification Checklist
- External boundary and dependencies are explicit; zero domain policy leaks into adapter code; failure translation is tested.
