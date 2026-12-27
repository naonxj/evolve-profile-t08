-- Existing account management: serialize mutations per account.
create or replace function public.t08_add_passkey(
  p_challenge_id uuid, p_user_id uuid, p_token_hash text,
  p_credential_id text, p_public_key text, p_counter bigint, p_name text,
  p_transports text[], p_device_type text, p_backed_up boolean
) returns public.passkeys language plpgsql security invoker set search_path = ''
as $$
declare v_key public.passkeys;
begin
  perform 1 from public.users where id=p_user_id for update;
  if not found then raise exception 'Account unavailable'; end if;
  perform 1 from public.sessions where token_hash=p_token_hash and user_id=p_user_id
    and revoked_at is null and expires_at>now() for update;
  if not found then raise exception 'Session unavailable'; end if;
  if not exists (select 1 from public.challenges where id=p_challenge_id
    and kind='add_passkey' and user_id=p_user_id and used_at is not null
    and used_at<=expires_at and used_at>now()-interval '2 minutes') then
    raise exception 'Challenge not claimed';
  end if;
  insert into public.passkeys(id,user_id,public_key,counter,name,transports,device_type,backed_up)
  values(p_credential_id,p_user_id,p_public_key,p_counter,p_name,p_transports,p_device_type,p_backed_up)
  returning * into v_key;
  return v_key;
end; $$;

create or replace function public.t08_delete_passkey(
  p_user_id uuid, p_token_hash text, p_credential_id text
) returns text language plpgsql security invoker set search_path = ''
as $$
begin
  perform 1 from public.users where id=p_user_id for update;
  if not found then return 'SESSION_INVALID'; end if;
  perform 1 from public.sessions where token_hash=p_token_hash and user_id=p_user_id
    and revoked_at is null and expires_at>now() for update;
  if not found then return 'SESSION_INVALID'; end if;
  if not exists (select 1 from public.passkeys where id=p_credential_id and user_id=p_user_id)
    then return 'CREDENTIAL_REJECTED'; end if;
  if (select count(*) from public.passkeys where user_id=p_user_id)<=1 then
    return 'LAST_PASSKEY';
  end if;
  delete from public.passkeys where id=p_credential_id and user_id=p_user_id;
  -- Force fresh authentication after a credential is removed, including other sessions.
  update public.sessions set revoked_at=now() where user_id=p_user_id and revoked_at is null;
  return 'DELETED';
end; $$;

revoke execute on function public.t08_add_passkey(uuid,uuid,text,text,text,bigint,text,text[],text,boolean),
  public.t08_delete_passkey(uuid,text,text) from public,anon,authenticated;
grant execute on function public.t08_add_passkey(uuid,uuid,text,text,text,bigint,text,text[],text,boolean),
  public.t08_delete_passkey(uuid,text,text) to service_role;
