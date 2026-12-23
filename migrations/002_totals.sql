-- How much was indexed, every five minutes while `public_statistics` is on:
-- the accounts a search could find, and the servers they were on. Counts, and
-- nothing about any one account.
CREATE TABLE totals (
    at timestamptz PRIMARY KEY DEFAULT now(),
    accounts bigint NOT NULL,
    servers bigint NOT NULL
);
