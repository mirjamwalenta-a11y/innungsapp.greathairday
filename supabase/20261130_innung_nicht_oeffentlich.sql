-- ════════════════════════════════════════════════════════════
--  Innungs-App: Tabellen nicht mehr ohne Anmeldung lesbar
--  Projekt wrxlaltgtgkdomklgrlj.
--
--  Fund des wöchentlichen Außen-Checks (lernquiz.greathairday, Issue #290,
--  2026-11-30): innungs_bereiche, innungs_interessierte, innungs_leitlinien,
--  innungs_seminare und innungs_trainerin_bereiche gaben mit dem öffentlichen
--  anon-Key Zeilen heraus. Entscheidung der Inhaberin: die Innungs-App ist
--  noch nicht im Einsatz und soll nicht öffentlich sein.
--
--  Was diese Datei tut:
--    * entzieht der Rolle anon alle Rechte auf jede Tabelle/View innungs_*
--      (auch Spaltenrechte, z. B. auf innungs_trainerinnen).
--    * Angemeldete (authenticated, z. B. die Organisatorin mit echtem Konto)
--      bleiben unverändert; ihre Rechte und Policies werden nicht angefasst.
--    * innung_login() bleibt aufrufbar (Login mit Kennung + PIN, mit Sperre
--      nach 5 Fehlversuchen).
--
--  Folge: Trainerinnen können nach dem Login vorerst keine Daten lesen,
--  weil die App sie bisher mit dem anon-Key lesen lässt. Bevor die App in
--  Einsatz geht, braucht der Trainerinnen-Login eine echte Sitzung
--  (CLAUDE.md, Regel 4).
--
--  Im Supabase SQL-Editor ausführen. Mehrfach ausführbar. Eine Transaktion.
-- ════════════════════════════════════════════════════════════
begin;

do $weg$
declare t text;
begin
  for t in
    select c.relname
      from pg_class c join pg_namespace n on n.oid = c.relnamespace
     where n.nspname = 'public' and c.relkind in ('r', 'p', 'v', 'm')
       and c.relname like 'innungs\_%'
  loop
    -- REVOKE auf die Tabelle entzieht auch alle Spaltenrechte
    execute format('revoke all on public.%I from anon', t);
  end loop;
end $weg$;

commit;

-- ── Kontrolle: erwartet keine Zeile (anon hat auf innungs_* keinerlei Rechte mehr) ──
select table_name, privilege_type
  from information_schema.role_table_grants
 where table_schema = 'public' and table_name like 'innungs\_%' and grantee = 'anon'
union all
select table_name || '.' || column_name, privilege_type
  from information_schema.column_privileges
 where table_schema = 'public' and table_name like 'innungs\_%' and grantee = 'anon';
