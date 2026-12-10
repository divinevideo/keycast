-- A counter that moves on every account status write.
--
-- PUT /api/admin/users/:pubkey/status can take `expected_status` as a
-- compare-and-set on status, but that compare cannot see a same-status write:
-- an automatic reactivation that read "suspended" still matches after a
-- moderator re-suspends the account, and would undo the re-suspend. A caller
-- that sends `expected_status_version` is refused if any status write landed
-- since it read the version.
--
-- The repository's status write (UserRepository::set_user_status_if) bumps the
-- counter explicitly on every write it applies, same-status writes included.
-- The trigger below is only a backstop for writes that bypass the repository:
-- it counts a real status change, and cannot see a same-status write.

-- The ALTER needs an ACCESS EXCLUSIVE lock on users. Give up rather than queue
-- every later read of the table behind a transaction that is still open.
SET LOCAL lock_timeout = '5s';

ALTER TABLE public.users ADD COLUMN status_version BIGINT NOT NULL DEFAULT 0;

CREATE FUNCTION public.bump_users_status_version() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    -- Skip when the statement already moved the counter itself.
    IF NEW.status IS DISTINCT FROM OLD.status
       AND NEW.status_version = OLD.status_version THEN
        NEW.status_version := OLD.status_version + 1;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER users_status_version_trigger
    BEFORE UPDATE OF status ON public.users
    FOR EACH ROW EXECUTE FUNCTION public.bump_users_status_version();

-- Classified readable: the counter carries no secret or personal data.
GRANT SELECT (status_version) ON public.users TO support_reader;
