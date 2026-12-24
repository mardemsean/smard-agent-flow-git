# How to Write an API Spec (`specs-api`)

An API spec governs an inbound interface boundary — HTTP route, RPC procedure, GraphQL resolver, CLI subcommand, or webhook receiver — defining exposed entry points, accepted payloads, returned statuses, validation errors, and delegation walls.

## When to Use `specs-api`
- Defining or evolving an HTTP endpoint, CLI command, RPC surface, or inbound webhook contract.
- Ensuring request validation and error mapping stay explicit and reviewable.
- Preventing inbound handlers from bypassing domain services to mutate storage directly.

## Authoring Steps
1. **Identify the Inbound Surface in `Exposes`:** List the concrete HTTP route (`POST /trips`), RPC method, or CLI command (`smaf plugin list`).
2. **Contract Inputs, Outputs, and Errors (`Accepts`, `Returns`, `Raises`):** Reference shared schema specs when payloads are large instead of duplicating long field inventories.
3. **Mandate Validation in `Must` and Delegation in `Must not`:** Require clear validation errors on malformed input and block direct persistence or unrelated domain side effects inside the handler.

## Canonical `.sdd` Example

```text
Spec: Create Trip API

Purpose:
  Validate inbound trip-creation requests and delegate creation to @TripCreationService.

Owns:
  ./create-trip.handler.ts
  ./create-trip.handler.test.ts

Exposes:
  `POST /trips`

Accepts:
  @CreateTripRequest
  trip name
  destination code

Returns:
  `201` with @TripResponse
  `400` with @ValidationErrorResponse (`MALFORMED_JSON`, `INVALID_REQUEST_SHAPE`, `TRIP_NAME_REQUIRED`, `DESTINATION_REQUIRED`)
  `500` with @ApiErrorResponse (`STORAGE_FAILURE`)

Raises:
  @MalformedJsonError
  @InvalidRequestShapeError
  @TripNameRequiredError
  @DestinationRequiredError

Must:
  Reject syntactically invalid JSON payloads with `400` and @ValidationErrorResponse (`["MALFORMED_JSON"]`) before field extraction or @TripCreationService invocation.
  Require a JSON object body whose `tripName` and `destinationCode` properties are strings (or absent/blank), returning `400` with @ValidationErrorResponse (`["INVALID_REQUEST_SHAPE"]`) for `null`, array, primitive, or non-string field types before calling @TripCreationService.
  Require non-empty trimmed `tripName` and `destinationCode` strings before calling @TripCreationService.
  Return `400` with @ValidationErrorResponse listing all violated field codes in `[TRIP_NAME_REQUIRED, DESTINATION_REQUIRED]` order (`["TRIP_NAME_REQUIRED"]`, `["DESTINATION_REQUIRED"]`, or `["TRIP_NAME_REQUIRED", "DESTINATION_REQUIRED"]` when both fields are missing or blank).
  Return `500` with @ApiErrorResponse carrying wire code `STORAGE_FAILURE` when @TripCreationService raises a storage failure.

Must not:
  Create itinerary items directly inside the HTTP handler.
  Bypass @TripCreationService to write storage records.

Depends on:
  @TripCreationService

Done when:
  Handler checks verify `201` @TripResponse body, `400` @ValidationErrorResponse (`["MALFORMED_JSON"]`) on syntactically invalid JSON without calling @TripCreationService, `400` @ValidationErrorResponse (`["INVALID_REQUEST_SHAPE"]`) on `null`/non-object payloads and non-string field values without calling @TripCreationService, `400` @ValidationErrorResponse bodies for single and combined missing/blank fields (`["TRIP_NAME_REQUIRED"]`, `["DESTINATION_REQUIRED"]`, and `["TRIP_NAME_REQUIRED", "DESTINATION_REQUIRED"]`) without calling @TripCreationService, `500` @ApiErrorResponse body for `STORAGE_FAILURE`, and zero direct storage or itinerary writes.
```

## Verification Checklist
- Entry points, request preconditions, status/return shapes, and error mappings are explicit; domain logic remains delegated to services declared in `Depends on`.
