-- The administrator who gave an account its address. `/forgot` sends a link there only while they could make one for
-- the account themselves; otherwise an address set for an editor would still open the account of a later owner.
-- Null: the person set it or accepted an invitation to it, or it came from the command line. Every address that exists
-- when this runs gets null as well: nobody wrote down who set it, and it counts as not set by an administrator.
ALTER TABLE auth.users ADD COLUMN email_set_by uuid REFERENCES auth.users;
