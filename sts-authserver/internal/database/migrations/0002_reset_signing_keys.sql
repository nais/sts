-- +goose Up
-- Signing keys are now stored encrypted. Delete the plaintext keys so STS generates new encrypted ones.
DELETE FROM rotatable_signing_keys;

