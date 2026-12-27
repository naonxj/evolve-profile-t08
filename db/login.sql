-- T08: atomically finish a verified login and rotate the browser session.
alter table public.sessions add column login_challenge_id uuid unique references public.challenges(id) on delete set null;
create or replace function public.t08_finish_login(
  p_challenge_id uuid, p_user_id uuid, p_credential_id text,
  p_expected_counter bigint, p_new_counter bigint, p_token_hash text,
  p_previous_token_hash text, p_backed_up boolean
) returns public.sessions
language plpgsql security invoker set search_path = ''
as $$
declare v_session public.sessions;
begin
  if not exists (select 1 from public.challenges c
    where c.id=p_challenge_id and c.kind='login' and c.user_id=p_user_id
      and c.used_at is not null and c.used_at <= c.expires_at
      and c.used_at > now() - interval '2 minutes') then
    raise exception 'Login challenge not claimed';
  end if;
  update public.passkeys set counter=p_new_counter, last_used_at=now(), backed_up=p_backed_up
   where id=p_credential_id and user_id=p_user_id and counter=p_expected_counter
     and (p_new_counter > p_expected_counter or (p_new_counter=0 and p_expected_counter=0));
  if not found then raise exception 'Credential not current'; end if;
  if p_previous_token_hash is not null then
    update public.sessions set revoked_at=now()
      where token_hash=p_previous_token_hash and revoked_at is null;
  end if;
  insert into public.sessions(token_hash,user_id,login_challenge_id)
  values(p_token_hash,p_user_id,p_challenge_id) returning * into v_session;
  return v_session;
end; $$;
revoke execute on function public.t08_finish_login(uuid,uuid,text,bigint,bigint,text,text,boolean) from public,anon,authenticated;
grant execute on function public.t08_finish_login(uuid,uuid,text,bigint,bigint,text,text,boolean) to service_role;
