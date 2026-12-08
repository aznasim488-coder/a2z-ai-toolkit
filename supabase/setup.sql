-- ============================================================================
-- A2Z Ai Toolkit — Supabase 1-User-1-PC + Multi-PC Admin Panel Schema
-- Safe to run on both new projects and existing projects (preserves users).
-- Paste this entire file into Supabase Dashboard -> SQL Editor -> Run.
-- ============================================================================

CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA extensions;

CREATE TABLE IF NOT EXISTS public.a2z_users (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    username text NOT NULL CHECK (username ~ '^[A-Za-z0-9_.-]{3,48}$'),
    password_hash text NOT NULL,
    is_admin boolean NOT NULL DEFAULT false,
    is_active boolean NOT NULL DEFAULT true,
    expires_at timestamptz NULL,
    bound_hwid text NULL CHECK (bound_hwid IS NULL OR bound_hwid ~ '^[0-9a-f]{64}$'),
    bound_device_label text NULL,
    bound_at timestamptz NULL,
    active_session_token text NULL,
    last_login_at timestamptz NULL,
    notes text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now()
);

-- Upgrade existing table idempotently if created from the earlier schema:
ALTER TABLE public.a2z_users
    ADD COLUMN IF NOT EXISTS is_admin boolean NOT NULL DEFAULT false;

-- Promote the 'admin' account to multi-PC administrator automatically if present:
UPDATE public.a2z_users
   SET is_admin = true,
       bound_hwid = NULL,
       bound_device_label = NULL,
       bound_at = NULL
 WHERE lower(username) = 'admin';

CREATE UNIQUE INDEX IF NOT EXISTS a2z_users_username_lower_idx
    ON public.a2z_users (lower(username));

-- Strict Row-Level Security: anon key can NEVER read or write the table directly.
ALTER TABLE public.a2z_users ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.a2z_users FORCE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.a2z_users FROM PUBLIC, anon, authenticated;

-- Helper guard 1: service_role or SQL Editor superuser (for CLI admin_users.py).
CREATE OR REPLACE FUNCTION public._a2z_require_admin()
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions
AS $$
DECLARE
    v_jwt_role text;
BEGIN
    v_jwt_role := coalesce(
        nullif(current_setting('request.jwt.claim.role', true), ''),
        (nullif(current_setting('request.jwt.claims', true), '')::jsonb ->> 'role'),
        ''
    );
    IF v_jwt_role <> 'service_role' AND current_user NOT IN ('postgres', 'supabase_admin', 'service_role') THEN
        RAISE EXCEPTION 'Admin service_role key required';
    END IF;
END;
$$;

REVOKE ALL ON FUNCTION public._a2z_require_admin() FROM PUBLIC, anon, authenticated;

-- Helper guard 2: verified in-app admin session token (for built-in EXE Admin Panel,
-- allowing the .exe to manage users securely WITHOUT bundling service_role_key!).
CREATE OR REPLACE FUNCTION public._a2z_require_admin_session(
    p_admin_username text,
    p_admin_session_token text
)
RETURNS public.a2z_users
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions
AS $$
DECLARE
    v_admin public.a2z_users%ROWTYPE;
    v_hash text;
BEGIN
    IF trim(coalesce(p_admin_username, '')) = '' OR trim(coalesce(p_admin_session_token, '')) = '' THEN
        RAISE EXCEPTION 'Admin authentication required';
    END IF;

    SELECT *
      INTO v_admin
      FROM public.a2z_users
     WHERE lower(username) = lower(trim(p_admin_username));

    IF NOT FOUND OR NOT v_admin.is_admin OR NOT v_admin.is_active THEN
        RAISE EXCEPTION 'Admin privileges required';
    END IF;

    IF v_admin.expires_at IS NOT NULL AND v_admin.expires_at <= now() THEN
        RAISE EXCEPTION 'Admin account expired';
    END IF;

    v_hash := encode(digest(trim(p_admin_session_token), 'sha256'), 'hex');
    IF v_admin.active_session_token IS NULL OR v_admin.active_session_token <> v_hash THEN
        RAISE EXCEPTION 'Admin session expired. Sign in again.';
    END IF;

    RETURN v_admin;
END;
$$;

REVOKE ALL ON FUNCTION public._a2z_require_admin_session(text, text) FROM PUBLIC, anon, authenticated;

-- ============================================================================
-- Client RPC 1: Login (1-User-1-PC for standard users; ANY PC for Admins!)
-- ============================================================================
CREATE OR REPLACE FUNCTION public.a2z_client_login(
    p_username text,
    p_password text,
    p_hwid text,
    p_device_label text DEFAULT ''
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions
AS $$
DECLARE
    v_user public.a2z_users%ROWTYPE;
    v_clean_user text := trim(coalesce(p_username, ''));
    v_clean_hwid text := lower(trim(coalesce(p_hwid, '')));
    v_newly_bound boolean := false;
    v_token text;
    v_token_hash text;
BEGIN
    IF v_clean_user = '' OR coalesce(p_password, '') = '' THEN
        RETURN jsonb_build_object(
            'ok', false,
            'code', 'invalid_credentials',
            'message', 'Enter both username and password.'
        );
    END IF;

    IF v_clean_hwid !~ '^[0-9a-f]{64}$' THEN
        RETURN jsonb_build_object(
            'ok', false,
            'code', 'invalid_hwid',
            'message', 'Could not verify this PC hardware fingerprint.'
        );
    END IF;

    SELECT *
      INTO v_user
      FROM public.a2z_users
     WHERE lower(username) = lower(v_clean_user)
       FOR UPDATE;

    IF NOT FOUND THEN
        PERFORM crypt(p_password, '$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy');
        RETURN jsonb_build_object(
            'ok', false,
            'code', 'invalid_credentials',
            'message', 'Invalid username or password.'
        );
    END IF;

    IF v_user.password_hash <> crypt(p_password, v_user.password_hash) THEN
        RETURN jsonb_build_object(
            'ok', false,
            'code', 'invalid_credentials',
            'message', 'Invalid username or password.'
        );
    END IF;

    IF NOT v_user.is_active THEN
        RETURN jsonb_build_object(
            'ok', false,
            'code', 'account_blocked',
            'message', 'This account is banned. Contact Admin.'
        );
    END IF;

    IF v_user.expires_at IS NOT NULL AND v_user.expires_at <= now() THEN
        RETURN jsonb_build_object(
            'ok', false,
            'code', 'account_expired',
            'message', 'This account validation date has expired. Contact Admin to renew.'
        );
    END IF;

    -- Standard users lock to 1 PC; Admin accounts can log in from ANY PC.
    IF NOT v_user.is_admin THEN
        IF v_user.bound_hwid IS NULL OR v_user.bound_hwid = '' THEN
            v_newly_bound := true;
        ELSIF v_user.bound_hwid <> v_clean_hwid THEN
            RETURN jsonb_build_object(
                'ok', false,
                'code', 'hwid_mismatch',
                'message', 'This account is already bound to another PC (1-user-1-device lock). Contact Admin to reset your PC lock.'
            );
        END IF;
    END IF;

    v_token := encode(gen_random_bytes(32), 'hex');
    v_token_hash := encode(digest(v_token, 'sha256'), 'hex');

    IF v_user.is_admin THEN
        UPDATE public.a2z_users
           SET bound_hwid = NULL,
               bound_device_label = left(trim(coalesce(p_device_label, '')), 64),
               active_session_token = v_token_hash,
               last_login_at = now()
         WHERE id = v_user.id;
    ELSE
        UPDATE public.a2z_users
           SET bound_hwid = COALESCE(NULLIF(bound_hwid, ''), v_clean_hwid),
               bound_device_label = CASE
                   WHEN bound_hwid IS NULL OR bound_hwid = '' THEN left(trim(coalesce(p_device_label, '')), 64)
                   ELSE bound_device_label
               END,
               bound_at = COALESCE(bound_at, now()),
               active_session_token = v_token_hash,
               last_login_at = now()
         WHERE id = v_user.id;
    END IF;

    RETURN jsonb_build_object(
        'ok', true,
        'username', v_user.username,
        'is_admin', v_user.is_admin,
        'session_token', v_token,
        'expires_at', v_user.expires_at,
        'hwid_prefix', CASE WHEN v_user.is_admin THEN 'ANY-PC' ELSE left(v_clean_hwid, 12) END,
        'newly_bound', v_newly_bound
    );
END;
$$;

REVOKE ALL ON FUNCTION public.a2z_client_login(text, text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.a2z_client_login(text, text, text, text) TO anon, authenticated, service_role;

-- ============================================================================
-- Client RPC 2: Live Session & HWID Re-Verification Before Every Action
-- ============================================================================
CREATE OR REPLACE FUNCTION public.a2z_verify_session(
    p_username text,
    p_session_token text,
    p_hwid text
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions
AS $$
DECLARE
    v_user public.a2z_users%ROWTYPE;
    v_clean_hwid text := lower(trim(coalesce(p_hwid, '')));
    v_token_hash text;
BEGIN
    IF trim(coalesce(p_username, '')) = '' OR trim(coalesce(p_session_token, '')) = '' OR v_clean_hwid !~ '^[0-9a-f]{64}$' THEN
        RETURN jsonb_build_object('ok', false, 'code', 'session_invalid', 'message', 'Session expired. Sign in again.');
    END IF;

    SELECT *
      INTO v_user
      FROM public.a2z_users
     WHERE lower(username) = lower(trim(p_username));

    IF NOT FOUND THEN
        RETURN jsonb_build_object('ok', false, 'code', 'session_invalid', 'message', 'Account not found. Sign in again.');
    END IF;

    IF NOT v_user.is_active THEN
        RETURN jsonb_build_object('ok', false, 'code', 'account_blocked', 'message', 'This account has been banned.');
    END IF;

    IF v_user.expires_at IS NOT NULL AND v_user.expires_at <= now() THEN
        RETURN jsonb_build_object('ok', false, 'code', 'account_expired', 'message', 'This account validation date has expired.');
    END IF;

    IF NOT v_user.is_admin AND (v_user.bound_hwid IS NULL OR v_user.bound_hwid <> v_clean_hwid) THEN
        RETURN jsonb_build_object('ok', false, 'code', 'hwid_mismatch', 'message', 'Device lock changed. Sign in again.');
    END IF;

    v_token_hash := encode(digest(trim(p_session_token), 'sha256'), 'hex');
    IF v_user.active_session_token IS NULL OR v_user.active_session_token <> v_token_hash THEN
        RETURN jsonb_build_object('ok', false, 'code', 'session_invalid', 'message', 'Session is no longer active. Sign in again.');
    END IF;

    RETURN jsonb_build_object(
        'ok', true,
        'username', v_user.username,
        'is_admin', v_user.is_admin,
        'expires_at', v_user.expires_at,
        'hwid_prefix', CASE WHEN v_user.is_admin THEN 'ANY-PC' ELSE left(v_clean_hwid, 12) END
    );
END;
$$;

REVOKE ALL ON FUNCTION public.a2z_verify_session(text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.a2z_verify_session(text, text, text) TO anon, authenticated, service_role;

-- ============================================================================
-- Client RPC 3: Logout
-- ============================================================================
CREATE OR REPLACE FUNCTION public.a2z_client_logout(
    p_username text,
    p_session_token text
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions
AS $$
DECLARE
    v_token_hash text;
BEGIN
    IF trim(coalesce(p_username, '')) <> '' AND trim(coalesce(p_session_token, '')) <> '' THEN
        v_token_hash := encode(digest(trim(p_session_token), 'sha256'), 'hex');
        UPDATE public.a2z_users
           SET active_session_token = NULL
         WHERE lower(username) = lower(trim(p_username))
           AND active_session_token = v_token_hash;
    END IF;
    RETURN jsonb_build_object('ok', true);
END;
$$;

REVOKE ALL ON FUNCTION public.a2z_client_logout(text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.a2z_client_logout(text, text) TO anon, authenticated, service_role;

-- ============================================================================
-- In-App EXE Admin Panel RPCs (Gated by verified Admin Session Token!)
-- ============================================================================
CREATE OR REPLACE FUNCTION public.a2z_panel_list_users(
    p_admin_username text,
    p_admin_session_token text
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions
AS $$
DECLARE
    v_rows jsonb;
BEGIN
    PERFORM public._a2z_require_admin_session(p_admin_username, p_admin_session_token);

    SELECT coalesce(jsonb_agg(jsonb_build_object(
        'username', u.username,
        'is_admin', u.is_admin,
        'is_active', u.is_active,
        'expires_at', u.expires_at,
        'expired', (u.expires_at IS NOT NULL AND u.expires_at <= now()),
        'hwid_bound', (NOT u.is_admin AND u.bound_hwid IS NOT NULL AND u.bound_hwid <> ''),
        'hwid_prefix', CASE
            WHEN u.is_admin THEN 'ANY-PC'
            WHEN u.bound_hwid IS NOT NULL AND u.bound_hwid <> '' THEN left(u.bound_hwid, 12)
            ELSE ''
        END,
        'bound_device_label', coalesce(u.bound_device_label, ''),
        'bound_at', u.bound_at,
        'last_login_at', u.last_login_at,
        'notes', u.notes,
        'created_at', u.created_at
    ) ORDER BY u.is_admin DESC, u.created_at DESC), '[]'::jsonb)
    INTO v_rows
    FROM public.a2z_users u;

    RETURN jsonb_build_object('ok', true, 'users', v_rows);
EXCEPTION
    WHEN OTHERS THEN
        RETURN jsonb_build_object('ok', false, 'message', SQLERRM);
END;
$$;

CREATE OR REPLACE FUNCTION public.a2z_panel_create_user(
    p_admin_username text,
    p_admin_session_token text,
    p_username text,
    p_password text,
    p_expires_at timestamptz DEFAULT NULL,
    p_notes text DEFAULT '',
    p_is_admin boolean DEFAULT false
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions
AS $$
DECLARE
    v_clean_user text := trim(coalesce(p_username, ''));
    v_created public.a2z_users%ROWTYPE;
BEGIN
    PERFORM public._a2z_require_admin_session(p_admin_username, p_admin_session_token);

    IF v_clean_user !~ '^[A-Za-z0-9_.-]{3,48}$' THEN
        RETURN jsonb_build_object('ok', false, 'message', 'Username must be 3-48 characters (letters, digits, _, ., -).');
    END IF;
    IF length(coalesce(p_password, '')) < 6 THEN
        RETURN jsonb_build_object('ok', false, 'message', 'Password must be at least 6 characters.');
    END IF;

    INSERT INTO public.a2z_users (username, password_hash, is_admin, expires_at, notes)
    VALUES (
        v_clean_user,
        crypt(p_password, gen_salt('bf', 10)),
        coalesce(p_is_admin, false),
        p_expires_at,
        left(coalesce(p_notes, ''), 200)
    )
    RETURNING * INTO v_created;

    RETURN jsonb_build_object(
        'ok', true,
        'username', v_created.username,
        'is_admin', v_created.is_admin,
        'is_active', v_created.is_active,
        'expires_at', v_created.expires_at
    );
EXCEPTION
    WHEN unique_violation THEN
        RETURN jsonb_build_object('ok', false, 'message', 'Username already exists.');
    WHEN OTHERS THEN
        RETURN jsonb_build_object('ok', false, 'message', SQLERRM);
END;
$$;

CREATE OR REPLACE FUNCTION public.a2z_panel_set_active(
    p_admin_username text,
    p_admin_session_token text,
    p_username text,
    p_active boolean
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions
AS $$
DECLARE
    v_admin public.a2z_users%ROWTYPE;
    v_target text;
BEGIN
    v_admin := public._a2z_require_admin_session(p_admin_username, p_admin_session_token);

    IF NOT coalesce(p_active, false) AND lower(trim(coalesce(p_username, ''))) = lower(v_admin.username) THEN
        RETURN jsonb_build_object('ok', false, 'message', 'You cannot ban your own active admin account.');
    END IF;

    UPDATE public.a2z_users
       SET is_active = coalesce(p_active, false),
           active_session_token = CASE WHEN coalesce(p_active, false) THEN active_session_token ELSE NULL END
     WHERE lower(username) = lower(trim(coalesce(p_username, '')))
     RETURNING username INTO v_target;

    IF v_target IS NULL THEN
        RETURN jsonb_build_object('ok', false, 'message', 'User not found.');
    END IF;
    RETURN jsonb_build_object('ok', true, 'username', v_target, 'is_active', coalesce(p_active, false));
EXCEPTION
    WHEN OTHERS THEN
        RETURN jsonb_build_object('ok', false, 'message', SQLERRM);
END;
$$;

CREATE OR REPLACE FUNCTION public.a2z_panel_set_validation_date(
    p_admin_username text,
    p_admin_session_token text,
    p_username text,
    p_expires_at timestamptz DEFAULT NULL
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions
AS $$
DECLARE
    v_target text;
BEGIN
    PERFORM public._a2z_require_admin_session(p_admin_username, p_admin_session_token);

    UPDATE public.a2z_users
       SET expires_at = p_expires_at
     WHERE lower(username) = lower(trim(coalesce(p_username, '')))
     RETURNING username INTO v_target;

    IF v_target IS NULL THEN
        RETURN jsonb_build_object('ok', false, 'message', 'User not found.');
    END IF;
    RETURN jsonb_build_object('ok', true, 'username', v_target, 'expires_at', p_expires_at);
EXCEPTION
    WHEN OTHERS THEN
        RETURN jsonb_build_object('ok', false, 'message', SQLERRM);
END;
$$;

CREATE OR REPLACE FUNCTION public.a2z_panel_reset_hwid(
    p_admin_username text,
    p_admin_session_token text,
    p_username text
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions
AS $$
DECLARE
    v_target text;
BEGIN
    PERFORM public._a2z_require_admin_session(p_admin_username, p_admin_session_token);

    UPDATE public.a2z_users
       SET bound_hwid = NULL,
           bound_device_label = NULL,
           bound_at = NULL,
           active_session_token = NULL
     WHERE lower(username) = lower(trim(coalesce(p_username, '')))
     RETURNING username INTO v_target;

    IF v_target IS NULL THEN
        RETURN jsonb_build_object('ok', false, 'message', 'User not found.');
    END IF;
    RETURN jsonb_build_object('ok', true, 'username', v_target);
EXCEPTION
    WHEN OTHERS THEN
        RETURN jsonb_build_object('ok', false, 'message', SQLERRM);
END;
$$;

CREATE OR REPLACE FUNCTION public.a2z_panel_set_password(
    p_admin_username text,
    p_admin_session_token text,
    p_username text,
    p_password text
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions
AS $$
DECLARE
    v_admin public.a2z_users%ROWTYPE;
    v_target text;
BEGIN
    v_admin := public._a2z_require_admin_session(p_admin_username, p_admin_session_token);

    IF length(coalesce(p_password, '')) < 6 THEN
        RETURN jsonb_build_object('ok', false, 'message', 'Password must be at least 6 characters.');
    END IF;

    UPDATE public.a2z_users
       SET password_hash = crypt(p_password, gen_salt('bf', 10)),
           active_session_token = CASE
               WHEN lower(username) = lower(v_admin.username) THEN active_session_token
               ELSE NULL
           END
     WHERE lower(username) = lower(trim(coalesce(p_username, '')))
     RETURNING username INTO v_target;

    IF v_target IS NULL THEN
        RETURN jsonb_build_object('ok', false, 'message', 'User not found.');
    END IF;
    RETURN jsonb_build_object('ok', true, 'username', v_target);
EXCEPTION
    WHEN OTHERS THEN
        RETURN jsonb_build_object('ok', false, 'message', SQLERRM);
END;
$$;

CREATE OR REPLACE FUNCTION public.a2z_panel_delete_user(
    p_admin_username text,
    p_admin_session_token text,
    p_username text
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions
AS $$
DECLARE
    v_admin public.a2z_users%ROWTYPE;
    v_target text;
BEGIN
    v_admin := public._a2z_require_admin_session(p_admin_username, p_admin_session_token);

    IF lower(trim(coalesce(p_username, ''))) = lower(v_admin.username) THEN
        RETURN jsonb_build_object('ok', false, 'message', 'You cannot delete your own active admin account.');
    END IF;

    DELETE FROM public.a2z_users
     WHERE lower(username) = lower(trim(coalesce(p_username, '')))
     RETURNING username INTO v_target;

    IF v_target IS NULL THEN
        RETURN jsonb_build_object('ok', false, 'message', 'User not found.');
    END IF;
    RETURN jsonb_build_object('ok', true, 'username', v_target);
EXCEPTION
    WHEN OTHERS THEN
        RETURN jsonb_build_object('ok', false, 'message', SQLERRM);
END;
$$;

REVOKE ALL ON FUNCTION public.a2z_panel_list_users(text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.a2z_panel_create_user(text, text, text, text, timestamptz, text, boolean) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.a2z_panel_set_active(text, text, text, boolean) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.a2z_panel_set_validation_date(text, text, text, timestamptz) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.a2z_panel_reset_hwid(text, text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.a2z_panel_set_password(text, text, text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.a2z_panel_delete_user(text, text, text) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION public.a2z_panel_list_users(text, text) TO anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.a2z_panel_create_user(text, text, text, text, timestamptz, text, boolean) TO anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.a2z_panel_set_active(text, text, text, boolean) TO anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.a2z_panel_set_validation_date(text, text, text, timestamptz) TO anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.a2z_panel_reset_hwid(text, text, text) TO anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.a2z_panel_set_password(text, text, text, text) TO anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.a2z_panel_delete_user(text, text, text) TO anon, authenticated, service_role;

-- ============================================================================
-- CLI Service-Role Admin RPCs (for admin_users.py CLI)
-- ============================================================================
DROP FUNCTION IF EXISTS public.a2z_admin_create_user(text, text, integer, text);
CREATE OR REPLACE FUNCTION public.a2z_admin_create_user(
    p_username text,
    p_password text,
    p_days integer DEFAULT NULL,
    p_notes text DEFAULT '',
    p_is_admin boolean DEFAULT false
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions
AS $$
DECLARE
    v_clean_user text := trim(coalesce(p_username, ''));
    v_expires timestamptz := NULL;
    v_created public.a2z_users%ROWTYPE;
BEGIN
    PERFORM public._a2z_require_admin();

    IF v_clean_user !~ '^[A-Za-z0-9_.-]{3,48}$' THEN
        RETURN jsonb_build_object('ok', false, 'message', 'Username must be 3-48 characters (letters, digits, _, ., -).');
    END IF;
    IF length(coalesce(p_password, '')) < 6 THEN
        RETURN jsonb_build_object('ok', false, 'message', 'Password must be at least 6 characters.');
    END IF;
    IF p_days IS NOT NULL AND p_days > 0 THEN
        v_expires := now() + make_interval(days => p_days);
    END IF;

    INSERT INTO public.a2z_users (username, password_hash, is_admin, expires_at, notes)
    VALUES (
        v_clean_user,
        crypt(p_password, gen_salt('bf', 10)),
        coalesce(p_is_admin, false),
        v_expires,
        left(coalesce(p_notes, ''), 200)
    )
    RETURNING * INTO v_created;

    RETURN jsonb_build_object(
        'ok', true,
        'username', v_created.username,
        'is_admin', v_created.is_admin,
        'is_active', v_created.is_active,
        'expires_at', v_created.expires_at
    );
EXCEPTION
    WHEN unique_violation THEN
        RETURN jsonb_build_object('ok', false, 'message', 'Username already exists.');
END;
$$;

CREATE OR REPLACE FUNCTION public.a2z_admin_list_users()
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions
AS $$
DECLARE
    v_rows jsonb;
BEGIN
    PERFORM public._a2z_require_admin();

    SELECT coalesce(jsonb_agg(jsonb_build_object(
        'username', u.username,
        'is_admin', u.is_admin,
        'is_active', u.is_active,
        'expires_at', u.expires_at,
        'expired', (u.expires_at IS NOT NULL AND u.expires_at <= now()),
        'hwid_bound', (NOT u.is_admin AND u.bound_hwid IS NOT NULL AND u.bound_hwid <> ''),
        'hwid_prefix', CASE
            WHEN u.is_admin THEN 'ANY-PC'
            WHEN u.bound_hwid IS NOT NULL AND u.bound_hwid <> '' THEN left(u.bound_hwid, 12)
            ELSE ''
        END,
        'bound_device_label', coalesce(u.bound_device_label, ''),
        'bound_at', u.bound_at,
        'last_login_at', u.last_login_at,
        'notes', u.notes,
        'created_at', u.created_at
    ) ORDER BY u.is_admin DESC, u.created_at DESC), '[]'::jsonb)
    INTO v_rows
    FROM public.a2z_users u;

    RETURN jsonb_build_object('ok', true, 'users', v_rows);
END;
$$;

CREATE OR REPLACE FUNCTION public.a2z_admin_reset_hwid(p_username text)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions
AS $$
DECLARE
    v_target text;
BEGIN
    PERFORM public._a2z_require_admin();

    UPDATE public.a2z_users
       SET bound_hwid = NULL,
           bound_device_label = NULL,
           bound_at = NULL,
           active_session_token = NULL
     WHERE lower(username) = lower(trim(coalesce(p_username, '')))
     RETURNING username INTO v_target;

    IF v_target IS NULL THEN
        RETURN jsonb_build_object('ok', false, 'message', 'User not found.');
    END IF;
    RETURN jsonb_build_object('ok', true, 'username', v_target);
END;
$$;

CREATE OR REPLACE FUNCTION public.a2z_admin_set_active(p_username text, p_active boolean)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions
AS $$
DECLARE
    v_target text;
BEGIN
    PERFORM public._a2z_require_admin();

    UPDATE public.a2z_users
       SET is_active = coalesce(p_active, false),
           active_session_token = CASE WHEN coalesce(p_active, false) THEN active_session_token ELSE NULL END
     WHERE lower(username) = lower(trim(coalesce(p_username, '')))
     RETURNING username INTO v_target;

    IF v_target IS NULL THEN
        RETURN jsonb_build_object('ok', false, 'message', 'User not found.');
    END IF;
    RETURN jsonb_build_object('ok', true, 'username', v_target, 'is_active', coalesce(p_active, false));
END;
$$;

CREATE OR REPLACE FUNCTION public.a2z_admin_set_expiry(p_username text, p_days integer DEFAULT NULL)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions
AS $$
DECLARE
    v_target text;
    v_expires timestamptz := NULL;
BEGIN
    PERFORM public._a2z_require_admin();

    IF p_days IS NOT NULL AND p_days > 0 THEN
        v_expires := now() + make_interval(days => p_days);
    END IF;

    UPDATE public.a2z_users
       SET expires_at = v_expires
     WHERE lower(username) = lower(trim(coalesce(p_username, '')))
     RETURNING username INTO v_target;

    IF v_target IS NULL THEN
        RETURN jsonb_build_object('ok', false, 'message', 'User not found.');
    END IF;
    RETURN jsonb_build_object('ok', true, 'username', v_target, 'expires_at', v_expires);
END;
$$;

CREATE OR REPLACE FUNCTION public.a2z_admin_set_password(p_username text, p_password text)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions
AS $$
DECLARE
    v_target text;
BEGIN
    PERFORM public._a2z_require_admin();

    IF length(coalesce(p_password, '')) < 6 THEN
        RETURN jsonb_build_object('ok', false, 'message', 'Password must be at least 6 characters.');
    END IF;

    UPDATE public.a2z_users
       SET password_hash = crypt(p_password, gen_salt('bf', 10)),
           active_session_token = NULL
     WHERE lower(username) = lower(trim(coalesce(p_username, '')))
     RETURNING username INTO v_target;

    IF v_target IS NULL THEN
        RETURN jsonb_build_object('ok', false, 'message', 'User not found.');
    END IF;
    RETURN jsonb_build_object('ok', true, 'username', v_target);
END;
$$;

CREATE OR REPLACE FUNCTION public.a2z_admin_delete_user(p_username text)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions
AS $$
DECLARE
    v_target text;
BEGIN
    PERFORM public._a2z_require_admin();

    DELETE FROM public.a2z_users
     WHERE lower(username) = lower(trim(coalesce(p_username, '')))
     RETURNING username INTO v_target;

    IF v_target IS NULL THEN
        RETURN jsonb_build_object('ok', false, 'message', 'User not found.');
    END IF;
    RETURN jsonb_build_object('ok', true, 'username', v_target);
END;
$$;

REVOKE ALL ON FUNCTION public.a2z_admin_create_user(text, text, integer, text, boolean) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.a2z_admin_list_users() FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.a2z_admin_reset_hwid(text) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.a2z_admin_set_active(text, boolean) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.a2z_admin_set_expiry(text, integer) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.a2z_admin_set_password(text, text) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.a2z_admin_delete_user(text) FROM PUBLIC, anon, authenticated;

GRANT EXECUTE ON FUNCTION public.a2z_admin_create_user(text, text, integer, text, boolean) TO service_role;
GRANT EXECUTE ON FUNCTION public.a2z_admin_list_users() TO service_role;
GRANT EXECUTE ON FUNCTION public.a2z_admin_reset_hwid(text) TO service_role;
GRANT EXECUTE ON FUNCTION public.a2z_admin_set_active(text, boolean) TO service_role;
GRANT EXECUTE ON FUNCTION public.a2z_admin_set_expiry(text, integer) TO service_role;
GRANT EXECUTE ON FUNCTION public.a2z_admin_set_password(text, text) TO service_role;
GRANT EXECUTE ON FUNCTION public.a2z_admin_delete_user(text) TO service_role;
