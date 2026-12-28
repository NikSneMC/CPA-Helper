-- +goose Up
ALTER TABLE user_identities ADD COLUMN profile_username TEXT;
ALTER TABLE user_identities ADD COLUMN profile_name TEXT;

-- +goose Down
ALTER TABLE user_identities DROP COLUMN profile_name;
ALTER TABLE user_identities DROP COLUMN profile_username;
