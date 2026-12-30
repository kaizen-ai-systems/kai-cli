--
-- PostgreSQL database dump
--

\restrict UIg4ka94FdkV51ZbsFToze6Rv0iCe34SfzocPbAb3hc0UNrNogcc18FQ33MHvCZ

-- Dumped from database version 17.12 (Debian 17.12-1.pgdg13+1)
-- Dumped by pg_dump version 17.12 (Debian 17.12-1.pgdg13+1)

SET statement_timeout = 0;
SET lock_timeout = 0;
SET idle_in_transaction_session_timeout = 0;
SET transaction_timeout = 0;
SET client_encoding = 'UTF8';
SET standard_conforming_strings = on;
SELECT pg_catalog.set_config('search_path', '', false);
SET check_function_bodies = false;
SET xmloption = content;
SET client_min_messages = warning;
SET row_security = off;

--
-- Name: billing; Type: SCHEMA; Schema: -; Owner: postgres
--

CREATE SCHEMA billing;


ALTER SCHEMA billing OWNER TO postgres;

--
-- Name: numeric_order; Type: COLLATION; Schema: public; Owner: postgres
--

CREATE COLLATION public.numeric_order (provider = icu, locale = 'en-u-kn');


ALTER COLLATION public.numeric_order OWNER TO postgres;

--
-- Name: citext; Type: EXTENSION; Schema: -; Owner: -
--

CREATE EXTENSION IF NOT EXISTS citext WITH SCHEMA public;


--
-- Name: EXTENSION citext; Type: COMMENT; Schema: -; Owner: 
--

COMMENT ON EXTENSION citext IS 'data type for case-insensitive character strings';


--
-- Name: contact; Type: DOMAIN; Schema: public; Owner: postgres
--

CREATE DOMAIN public.contact AS text
	CONSTRAINT contact_check CHECK ((VALUE ~ '@'::text));


ALTER DOMAIN public.contact OWNER TO postgres;

--
-- Name: seat_state; Type: TYPE; Schema: public; Owner: postgres
--

CREATE TYPE public.seat_state AS ENUM (
    'active',
    'paused; not billed',
    'it''s gone'
);


ALTER TYPE public.seat_state OWNER TO postgres;

--
-- Name: nothing(); Type: PROCEDURE; Schema: public; Owner: postgres
--

CREATE PROCEDURE public.nothing()
    LANGUAGE sql
    AS $$SELECT 1;$$;


ALTER PROCEDURE public.nothing() OWNER TO postgres;

--
-- Name: touch(); Type: FUNCTION; Schema: public; Owner: postgres
--

CREATE FUNCTION public.touch() RETURNS trigger
    LANGUAGE plpgsql
    AS $_$
BEGIN
  INSERT INTO billing.import_rows VALUES (1, 'x'); -- $$ inside
  RETURN NEW;
END
$_$;


ALTER FUNCTION public.touch() OWNER TO postgres;

SET default_tablespace = '';

SET default_table_access_method = heap;

--
-- Name: import_rows; Type: TABLE; Schema: billing; Owner: postgres
--

CREATE UNLOGGED TABLE billing.import_rows (
    line integer,
    body text
)
WITH (fillfactor='70');


ALTER TABLE billing.import_rows OWNER TO postgres;

--
-- Name: invoice_number; Type: SEQUENCE; Schema: billing; Owner: postgres
--

CREATE SEQUENCE billing.invoice_number
    START WITH 1000
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE billing.invoice_number OWNER TO postgres;

--
-- Name: plans; Type: TABLE; Schema: billing; Owner: postgres
--

CREATE TABLE billing.plans (
    code text NOT NULL,
    price numeric(10,2) DEFAULT ((1 + 2) * 3) NOT NULL
);


ALTER TABLE billing.plans OWNER TO postgres;

--
-- Name: Audit.Log; Type: TABLE; Schema: public; Owner: postgres
--

CREATE TABLE public."Audit.Log" (
    "Org Id" text NOT NULL,
    "select" integer,
    "quo""te" text
);


ALTER TABLE public."Audit.Log" OWNER TO postgres;

--
-- Name: seats; Type: TABLE; Schema: public; Owner: postgres
--

CREATE TABLE public.seats (
    org_id text NOT NULL,
    team_id bigint NOT NULL,
    user_id uuid NOT NULL,
    plan_code text DEFAULT 'basic'::text NOT NULL COLLATE pg_catalog."C",
    state public.seat_state DEFAULT 'active'::public.seat_state NOT NULL,
    month date NOT NULL,
    note text
);
ALTER TABLE ONLY public.seats ALTER COLUMN state SET (n_distinct=3);
ALTER TABLE ONLY public.seats ALTER COLUMN month SET STATISTICS 500;
ALTER TABLE ONLY public.seats ALTER COLUMN note SET STORAGE EXTERNAL;
ALTER TABLE ONLY public.seats ALTER COLUMN note SET COMPRESSION lz4;

ALTER TABLE ONLY public.seats REPLICA IDENTITY FULL;

ALTER TABLE ONLY public.seats FORCE ROW LEVEL SECURITY;


ALTER TABLE public.seats OWNER TO postgres;

--
-- Name: TABLE seats; Type: COMMENT; Schema: public; Owner: postgres
--

COMMENT ON TABLE public.seats IS 'One row per seat; it''s /* not */ a -- comment';


--
-- Name: COLUMN seats.note; Type: COMMENT; Schema: public; Owner: postgres
--

COMMENT ON COLUMN public.seats.note IS 'CREATE TABLE public.fake (org_id text);';


--
-- Name: active_seats; Type: VIEW; Schema: public; Owner: postgres
--

CREATE VIEW public.active_seats AS
 SELECT org_id,
    team_id
   FROM public.seats
  WHERE (state = 'active'::public.seat_state);


ALTER VIEW public.active_seats OWNER TO postgres;

--
-- Name: all_types; Type: TABLE; Schema: public; Owner: postgres
--

CREATE TABLE public.all_types (
    c_smallint smallint,
    c_integer integer,
    c_bigint bigint,
    c_real real,
    c_double double precision,
    c_numeric numeric,
    c_numeric_mod numeric(10,2),
    c_money money,
    c_boolean boolean,
    c_character character(10),
    c_varchar character varying,
    c_text text,
    c_internal_char "char",
    c_name name,
    c_bytea bytea,
    c_bit bit(3),
    c_varbit bit varying(5),
    c_uuid uuid,
    c_date date,
    c_time time without time zone,
    c_timetz time(2) with time zone,
    c_timestamp timestamp without time zone,
    c_timestamptz timestamp with time zone,
    c_interval interval,
    c_interval_fields interval day to second(3),
    c_json json,
    c_jsonb jsonb,
    c_jsonpath jsonpath,
    c_xml xml,
    c_inet inet,
    c_cidr cidr,
    c_macaddr macaddr,
    c_macaddr8 macaddr8,
    c_point point,
    c_line line,
    c_lseg lseg,
    c_box box,
    c_path path,
    c_polygon polygon,
    c_circle circle,
    c_tsvector tsvector,
    c_tsquery tsquery,
    c_oid oid,
    c_regclass regclass,
    c_pg_lsn pg_lsn,
    c_int4range int4range,
    c_tstzrange tstzrange,
    c_nummultirange nummultirange,
    c_enum public.seat_state,
    c_enum_array public.seat_state[],
    c_varchar_array character varying(20)[]
);


ALTER TABLE public.all_types OWNER TO postgres;

--
-- Name: contacts; Type: TABLE; Schema: public; Owner: postgres
--

CREATE TABLE public.contacts (
    org_id text NOT NULL,
    address public.contact NOT NULL
);


ALTER TABLE public.contacts OWNER TO postgres;

--
-- Name: events; Type: TABLE; Schema: public; Owner: postgres
--

CREATE TABLE public.events (
    org_id text NOT NULL,
    id bigint NOT NULL,
    created_at timestamp without time zone NOT NULL
)
PARTITION BY RANGE (created_at);


ALTER TABLE public.events OWNER TO postgres;

--
-- Name: events_2026_01; Type: TABLE; Schema: public; Owner: postgres
--

CREATE TABLE public.events_2026_01 (
    org_id text NOT NULL,
    id bigint NOT NULL,
    created_at timestamp without time zone NOT NULL
);


ALTER TABLE public.events_2026_01 OWNER TO postgres;

--
-- Name: events_2026_02; Type: TABLE; Schema: public; Owner: postgres
--

CREATE TABLE public.events_2026_02 (
    org_id text NOT NULL,
    id bigint NOT NULL,
    created_at timestamp without time zone NOT NULL
);


ALTER TABLE public.events_2026_02 OWNER TO postgres;

--
-- Name: seat_counts; Type: MATERIALIZED VIEW; Schema: public; Owner: postgres
--

CREATE MATERIALIZED VIEW public.seat_counts AS
 SELECT org_id,
    count(*) AS seats
   FROM public.seats
  GROUP BY org_id
  WITH NO DATA;


ALTER MATERIALIZED VIEW public.seat_counts OWNER TO postgres;

--
-- Name: teams; Type: TABLE; Schema: public; Owner: postgres
--

CREATE TABLE public.teams (
    org_id text NOT NULL COLLATE pg_catalog."C",
    id bigint NOT NULL,
    name character varying(255) DEFAULT 'NOT NULL; it''s a "default"'::character varying NOT NULL,
    settings jsonb DEFAULT '{"a;b": [1, 2]}'::jsonb,
    CONSTRAINT teams_name_check CHECK ((((name)::text <> ''::text) AND (char_length((name)::text) < 200)))
);


ALTER TABLE public.teams OWNER TO postgres;

--
-- Name: teams_id_seq; Type: SEQUENCE; Schema: public; Owner: postgres
--

ALTER TABLE public.teams ALTER COLUMN id ADD GENERATED BY DEFAULT AS IDENTITY (
    SEQUENCE NAME public.teams_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1
);


--
-- Name: users; Type: TABLE; Schema: public; Owner: postgres
--

CREATE TABLE public.users (
    org_id text NOT NULL,
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    email public.citext,
    "displayName" text COLLATE public.numeric_order,
    labels text[] DEFAULT ARRAY['a;b'::text, 'c[d'::text, '('::text] NOT NULL,
    scores integer[] DEFAULT '{}'::integer[],
    created_at timestamp(3) with time zone DEFAULT now(),
    email_length integer GENERATED ALWAYS AS (length((email)::text)) STORED,
    exclude boolean DEFAULT (NOT false),
    CONSTRAINT users_check CHECK (((email_length IS NOT NULL) OR (email IS NULL)))
);


ALTER TABLE public.users OWNER TO postgres;

--
-- Name: events_2026_01; Type: TABLE ATTACH; Schema: public; Owner: postgres
--

ALTER TABLE ONLY public.events ATTACH PARTITION public.events_2026_01 FOR VALUES FROM ('2026-01-01 00:00:00') TO ('2026-02-01 00:00:00');


--
-- Name: events_2026_02; Type: TABLE ATTACH; Schema: public; Owner: postgres
--

ALTER TABLE ONLY public.events ATTACH PARTITION public.events_2026_02 FOR VALUES FROM ('2026-02-01 00:00:00') TO ('2026-03-01 00:00:00');


--
-- Name: plans plans_pkey; Type: CONSTRAINT; Schema: billing; Owner: postgres
--

ALTER TABLE ONLY billing.plans
    ADD CONSTRAINT plans_pkey PRIMARY KEY (code);


--
-- Name: events events_pkey; Type: CONSTRAINT; Schema: public; Owner: postgres
--

ALTER TABLE ONLY public.events
    ADD CONSTRAINT events_pkey PRIMARY KEY (org_id, id, created_at);


--
-- Name: events_2026_01 events_2026_01_pkey; Type: CONSTRAINT; Schema: public; Owner: postgres
--

ALTER TABLE ONLY public.events_2026_01
    ADD CONSTRAINT events_2026_01_pkey PRIMARY KEY (org_id, id, created_at);


--
-- Name: events_2026_02 events_2026_02_pkey; Type: CONSTRAINT; Schema: public; Owner: postgres
--

ALTER TABLE ONLY public.events_2026_02
    ADD CONSTRAINT events_2026_02_pkey PRIMARY KEY (org_id, id, created_at);


--
-- Name: seats seats_pkey; Type: CONSTRAINT; Schema: public; Owner: postgres
--

ALTER TABLE ONLY public.seats
    ADD CONSTRAINT seats_pkey PRIMARY KEY (org_id, team_id, user_id, month);


--
-- Name: teams teams_pkey; Type: CONSTRAINT; Schema: public; Owner: postgres
--

ALTER TABLE ONLY public.teams
    ADD CONSTRAINT teams_pkey PRIMARY KEY (org_id, id);


--
-- Name: users users_pkey; Type: CONSTRAINT; Schema: public; Owner: postgres
--

ALTER TABLE ONLY public.users
    ADD CONSTRAINT users_pkey PRIMARY KEY (org_id, id);


--
-- Name: events_created_idx; Type: INDEX; Schema: public; Owner: postgres
--

CREATE INDEX events_created_idx ON ONLY public.events USING btree (created_at);


--
-- Name: events_2026_01_created_at_idx; Type: INDEX; Schema: public; Owner: postgres
--

CREATE INDEX events_2026_01_created_at_idx ON public.events_2026_01 USING btree (created_at);


--
-- Name: events_2026_02_created_at_idx; Type: INDEX; Schema: public; Owner: postgres
--

CREATE INDEX events_2026_02_created_at_idx ON public.events_2026_02 USING btree (created_at);


--
-- Name: seats_month_idx; Type: INDEX; Schema: public; Owner: postgres
--

CREATE INDEX seats_month_idx ON public.seats USING btree (month) WHERE (note IS NOT NULL);


--
-- Name: seats_user_idx; Type: INDEX; Schema: public; Owner: postgres
--

CREATE UNIQUE INDEX seats_user_idx ON public.seats USING btree (user_id, month);

ALTER TABLE public.seats CLUSTER ON seats_user_idx;


--
-- Name: events_2026_01_created_at_idx; Type: INDEX ATTACH; Schema: public; Owner: postgres
--

ALTER INDEX public.events_created_idx ATTACH PARTITION public.events_2026_01_created_at_idx;


--
-- Name: events_2026_01_pkey; Type: INDEX ATTACH; Schema: public; Owner: postgres
--

ALTER INDEX public.events_pkey ATTACH PARTITION public.events_2026_01_pkey;


--
-- Name: events_2026_02_created_at_idx; Type: INDEX ATTACH; Schema: public; Owner: postgres
--

ALTER INDEX public.events_created_idx ATTACH PARTITION public.events_2026_02_created_at_idx;


--
-- Name: events_2026_02_pkey; Type: INDEX ATTACH; Schema: public; Owner: postgres
--

ALTER INDEX public.events_pkey ATTACH PARTITION public.events_2026_02_pkey;


--
-- Name: seats seats_touch; Type: TRIGGER; Schema: public; Owner: postgres
--

CREATE TRIGGER seats_touch BEFORE UPDATE ON public.seats FOR EACH ROW EXECUTE FUNCTION public.touch();


--
-- Name: seats seats_plan_fk; Type: FK CONSTRAINT; Schema: public; Owner: postgres
--

ALTER TABLE ONLY public.seats
    ADD CONSTRAINT seats_plan_fk FOREIGN KEY (plan_code) REFERENCES billing.plans(code);


--
-- Name: seats seats_team_fk; Type: FK CONSTRAINT; Schema: public; Owner: postgres
--

ALTER TABLE ONLY public.seats
    ADD CONSTRAINT seats_team_fk FOREIGN KEY (org_id, team_id) REFERENCES public.teams(org_id, id) ON DELETE CASCADE;


--
-- Name: seats seats_user_fk; Type: FK CONSTRAINT; Schema: public; Owner: postgres
--

ALTER TABLE ONLY public.seats
    ADD CONSTRAINT seats_user_fk FOREIGN KEY (org_id, user_id) REFERENCES public.users(org_id, id) DEFERRABLE INITIALLY DEFERRED;


--
-- Name: seats; Type: ROW SECURITY; Schema: public; Owner: postgres
--

ALTER TABLE public.seats ENABLE ROW LEVEL SECURITY;

--
-- Name: seats seats_tenant; Type: POLICY; Schema: public; Owner: postgres
--

CREATE POLICY seats_tenant ON public.seats USING ((org_id = current_setting('app.current_tenant'::text)));


--
-- Name: TABLE teams; Type: ACL; Schema: public; Owner: postgres
--

GRANT SELECT ON TABLE public.teams TO PUBLIC;


--
-- Name: DEFAULT PRIVILEGES FOR TABLES; Type: DEFAULT ACL; Schema: billing; Owner: postgres
--

ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA billing GRANT SELECT ON TABLES TO PUBLIC;


--
-- PostgreSQL database dump complete
--

\unrestrict UIg4ka94FdkV51ZbsFToze6Rv0iCe34SfzocPbAb3hc0UNrNogcc18FQ33MHvCZ

