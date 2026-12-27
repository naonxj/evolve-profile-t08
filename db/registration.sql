-- Atomically save verified new account and credential; no orphan account on failure.
create or replace function public.t08_finish_registration(
  p_challenge_id uuid, p_user_id uuid, p_username text,
  p_credential_id text, p_public_key text, p_counter bigint,
  p_name text, p_transports text[], p_device_type text, p_backed_up boolean
) returns public.passkeys
language plpgsql security invoker set search_path = ''
as $$
declare v_passkey public.passkeys;
begin
  if not exists (
    select 1 from public.challenges c
    where c.id = p_challenge_id and c.kind = 'register'
      and c.user_id = p_user_id and c.username = p_username
      and c.used_at is not null and c.used_at <= c.expires_at
      and c.used_at > now() - interval '2 minutes'
  ) then
    raise exception 'Registration challenge not claimed';
  end if;
  insert into public.users(id, username) values (p_user_id, p_username);
  insert into public.passkeys(id, user_id, public_key, counter, name, transports, device_type, backed_up)
  values (p_credential_id, p_user_id, p_public_key, p_counter, p_name, p_transports, p_device_type, p_backed_up)
  returning * into v_passkey;
  insert into public.private_records(user_id, title, content)
  values (p_user_id, '가상 연구 노트: ' || p_username, '테스트를 위한 가상의 프로젝트 자료입니다. 계정별 식별 코드: ' || p_username);
  return v_passkey;
end; $$;
revoke execute on function public.t08_finish_registration(uuid,uuid,text,text,text,bigint,text,text[],text,boolean) from public,anon,authenticated;
grant execute on function public.t08_finish_registration(uuid,uuid,text,text,text,bigint,text,text[],text,boolean) to service_role;
