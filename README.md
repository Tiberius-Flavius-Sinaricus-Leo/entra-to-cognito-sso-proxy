# Entra to Cognito SSO proxy

This AWS Lambda service exposes a narrow OIDC broker in front of Amazon Cognito. It's whole purpose is assess the technical feasibilty and complexity of adapting the ENTRA-like SSO auth requests for Cognito, which does not support `id_token` as the `response_type`.

## Configuration

Required environment variables:

- `BROKER_ISSUER`
- `BROKER_CALLBACK_URL`
- `EXTERNAL_REDIRECT_URI`
- `COGNITO_DOMAIN`
- `COGNITO_ISSUER`
- `COGNITO_CLIENT_ID`
- `COGNITO_CLIENT_SECRET`
- `BROKER_SIGNING_PRIVATE_KEY_SECRET_ID`
- `BROKER_SIGNING_KEY_ID`
- `BROKER_STATE_SIGNING_SECRET_ID`

`BROKER_STATE_SIGNING_SECRET_ID` must reference a Secrets Manager value containing
at least 32 bytes. It may be a plain string or JSON with a
`state_signing_secret` property. This secret signs short-lived authorization state
envelopes so callbacks can be correlated without shared storage.

Optional environment variables:

- `BROKER_TOKEN_TTL_SECONDS` defaults to `300`.
- `BROKER_STATE_TTL_SECONDS` defaults to `600`.

The Lambda role requires `secretsmanager:GetSecretValue` for both configured
secret IDs.
