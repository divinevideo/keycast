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
-- counter itself. The trigger below counts every other statement that sets
-- status, same-status writes included: deployments run migrations before the new
-- revision serves, so during a rollout or after a rollback an instance that
-- predates this column can still re-suspend an account without bumping it.

-- The ALTER needs an ACCESS EXCLUSIVE lock on users. Give up rather than queue
-- every later read of the table behind a transaction that is still open.
SET LOCAL lock_timeout = '5s';

ALTER TABLE public.users ADD COLUMN status_version BIGINT NOT NULL DEFAULT 0;

CREATE FUNCTION public.bump_users_status_version() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    -- Skip when the statement already moved the counter itself, so one write
    -- counts once.
    IF NEW.status_version = OLD.status_version THEN
        NEW.status_version := OLD.status_version + 1;
    END IF;
    RETURN NEW;
END;
$$;

-- UPDATE OF status fires whenever status is in the SET list, even when its value
-- does not change. Updates that do not set status leave the counter alone.
CREATE TRIGGER users_status_version_trigger
    BEFORE UPDATE OF status ON public.users
    FOR EACH ROW EXECUTE FUNCTION public.bump_users_status_version();

-- Classified readable: the counter carries no secret or personal data.
GRANT SELECT (status_version) ON public.users TO support_reader;
