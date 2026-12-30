-- Invented schema. generate.sh loads it before it runs mysqldump.
SET NAMES utf8mb4;
CREATE TABLE plans (
  code varchar(20) NOT NULL PRIMARY KEY,
  price decimal(10,2) NOT NULL DEFAULT '9.90'
) DEFAULT CHARSET=utf8mb4;

CREATE TABLE teams (
  org_id varchar(64) NOT NULL,
  id bigint unsigned NOT NULL AUTO_INCREMENT,
  name varchar(255) NOT NULL DEFAULT 'NOT NULL; it''s a "default"' COMMENT 'a; b, (c',
  settings json DEFAULT NULL,
  PRIMARY KEY (org_id, id),
  UNIQUE KEY teams_id (id),
  CONSTRAINT teams_name_check CHECK (char_length(name) < 200)
) DEFAULT CHARSET=utf8mb4 COMMENT='it''s; a table';

CREATE TABLE users (
  org_id varchar(64) NOT NULL,
  id char(36) NOT NULL DEFAULT (uuid()),
  email varchar(320) CHARACTER SET latin1 COLLATE latin1_bin DEFAULT NULL,
  displayName varchar(100) COLLATE utf8mb4_bin DEFAULT NULL,
  plan enum('basic','it''s, complicated','café','a;b','x\\y') NOT NULL DEFAULT 'basic',
  flags set('a','b (c)','d''e') DEFAULT NULL,
  email_length int GENERATED ALWAYS AS (char_length(email)) STORED,
  email_upper varchar(320) GENERATED ALWAYS AS (upper(email)) VIRTUAL,
  score int NOT NULL DEFAULT '5' CHECK (score > 5--1),
  created_at timestamp(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
  PRIMARY KEY (org_id, id),
  KEY users_email (email(10) DESC),
  FULLTEXT KEY users_name (displayName),
  CHECK (score < 1000) NOT ENFORCED
) DEFAULT CHARSET=utf8mb4;

CREATE TABLE seats (
  org_id varchar(64) NOT NULL,
  team_id bigint unsigned NOT NULL,
  user_id char(36) NOT NULL,
  plan_code varchar(20) NOT NULL DEFAULT 'basic',
  month date NOT NULL,
  note text,
  PRIMARY KEY (org_id, team_id, user_id, month),
  CONSTRAINT seats_team_fk FOREIGN KEY (org_id, team_id) REFERENCES teams (org_id, id) ON DELETE CASCADE,
  CONSTRAINT seats_user_fk FOREIGN KEY (org_id, user_id) REFERENCES users (org_id, id),
  CONSTRAINT seats_plan_fk FOREIGN KEY (plan_code) REFERENCES plans (code)
) DEFAULT CHARSET=utf8mb4;

CREATE TABLE `Audit``Log` (
  `Org Id` varchar(64) NOT NULL,
  `select` int DEFAULT NULL,
  `hidden` int DEFAULT NULL INVISIBLE,
  legacy varchar(20) CHARACTER SET gbk DEFAULT NULL
) DEFAULT CHARSET=latin1;

CREATE TABLE events (
  org_id varchar(64) NOT NULL,
  id bigint NOT NULL,
  created_at datetime NOT NULL,
  PRIMARY KEY (org_id, id, created_at)
) DEFAULT CHARSET=utf8mb4
PARTITION BY RANGE COLUMNS (created_at) (
  PARTITION p2026_01 VALUES LESS THAN ('2026-02-01'),
  PARTITION p2026_02 VALUES LESS THAN (MAXVALUE)
);

CREATE TABLE all_types (
  c_tinyint tinyint(1) DEFAULT '1', c_smallint smallint, c_mediumint mediumint unsigned, c_int int, c_bigint bigint,
  c_zerofill int(8) unsigned zerofill, c_decimal decimal(12,4), c_float float, c_double double, c_bit bit(3) DEFAULT b'101',
  c_date date, c_datetime datetime(6), c_timestamp timestamp NULL DEFAULT NULL, c_time time, c_year year,
  c_char char(3), c_varchar varchar(10), c_binary binary(16), c_varbinary varbinary(16),
  c_tinyblob tinyblob, c_blob blob, c_mediumblob mediumblob, c_longblob longblob,
  c_tinytext tinytext, c_text text, c_mediumtext mediumtext, c_longtext longtext,
  c_json json DEFAULT (json_array(1, '2;3')), c_geometry geometry, c_point point NOT NULL SRID 4326, c_linestring linestring,
  c_polygon polygon, c_multipoint multipoint, c_multilinestring multilinestring, c_multipolygon multipolygon,
  c_geometrycollection geometrycollection, SPATIAL KEY all_types_point (c_point)
) DEFAULT CHARSET=utf8mb4 ROW_FORMAT=DYNAMIC;

CREATE VIEW active_seats AS SELECT org_id, team_id FROM seats WHERE note IS NULL;
