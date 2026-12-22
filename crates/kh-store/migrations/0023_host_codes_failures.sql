-- A wrong enrolment code can't be told apart from a guess at another machine's, so nothing counts failures for one code.
-- Bad attempts are limited by address instead.
ALTER TABLE host_codes DROP COLUMN failures;
