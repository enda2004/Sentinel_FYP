-- Staged intruder tests: an ordinary labelled session - one device alone next
-- to the antenna - whose device is deliberately NOT enrolled, a spare phone
-- standing in for a stranger. Its start is when the device was switched on or
-- brought in, so the first intruder alert for it is to give the time to flag.
-- It is still a single-device session, so its fingerprint can be graded like
-- any other.
ALTER TABLE identity_labels ADD COLUMN intruder BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE identity_labels ADD CONSTRAINT identity_labels_intruder_not_background
    CHECK (NOT (intruder AND background));
