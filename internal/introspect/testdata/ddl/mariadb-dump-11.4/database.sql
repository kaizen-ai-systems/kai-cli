/*M!999999\- enable the sandbox mode */ 
-- MariaDB dump 10.19-11.4.14-MariaDB, for debian-linux-gnu (aarch64)
--
-- Host: replica.internal    Database: appdb
-- ------------------------------------------------------
-- Server version	11.4.14-MariaDB-ubu2404

/*!40101 SET @OLD_CHARACTER_SET_CLIENT=@@CHARACTER_SET_CLIENT */;
/*!40101 SET @OLD_CHARACTER_SET_RESULTS=@@CHARACTER_SET_RESULTS */;
/*!40101 SET @OLD_COLLATION_CONNECTION=@@COLLATION_CONNECTION */;
/*!40101 SET NAMES utf8mb4 */;
/*!40103 SET @OLD_TIME_ZONE=@@TIME_ZONE */;
/*!40103 SET TIME_ZONE='+00:00' */;
/*!40014 SET @OLD_UNIQUE_CHECKS=@@UNIQUE_CHECKS, UNIQUE_CHECKS=0 */;
/*!40014 SET @OLD_FOREIGN_KEY_CHECKS=@@FOREIGN_KEY_CHECKS, FOREIGN_KEY_CHECKS=0 */;
/*!40101 SET @OLD_SQL_MODE=@@SQL_MODE, SQL_MODE='NO_AUTO_VALUE_ON_ZERO' */;
/*M!100616 SET @OLD_NOTE_VERBOSITY=@@NOTE_VERBOSITY, NOTE_VERBOSITY=0 */;

--
-- Current Database: `appdb`
--

CREATE DATABASE /*!32312 IF NOT EXISTS*/ `appdb` /*!40100 DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_uca1400_ai_ci */;

USE `appdb`;

--
-- Table structure for table `Audit``Log`
--

DROP TABLE IF EXISTS `Audit``Log`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `Audit``Log` (
  `Org Id` varchar(64) NOT NULL,
  `select` int(11) DEFAULT NULL,
  `hidden` int(11) INVISIBLE DEFAULT NULL,
  `legacy` varchar(20) CHARACTER SET gbk COLLATE gbk_chinese_ci DEFAULT NULL
) ENGINE=InnoDB DEFAULT CHARSET=latin1 COLLATE=latin1_swedish_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Temporary table structure for view `active_seats`
--

DROP TABLE IF EXISTS `active_seats`;
/*!50001 DROP VIEW IF EXISTS `active_seats`*/;
SET @saved_cs_client     = @@character_set_client;
SET character_set_client = utf8mb4;
/*!50001 CREATE VIEW `active_seats` AS SELECT
 NULL AS `org_id`,
 NULL AS `team_id` */;
SET character_set_client = @saved_cs_client;

--
-- Table structure for table `all_types`
--

DROP TABLE IF EXISTS `all_types`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `all_types` (
  `c_tinyint` tinyint(1) DEFAULT 1,
  `c_smallint` smallint(6) DEFAULT NULL,
  `c_mediumint` mediumint(8) unsigned DEFAULT NULL,
  `c_int` int(11) DEFAULT NULL,
  `c_bigint` bigint(20) DEFAULT NULL,
  `c_zerofill` int(8) unsigned zerofill DEFAULT NULL,
  `c_decimal` decimal(12,4) DEFAULT NULL,
  `c_float` float DEFAULT NULL,
  `c_double` double DEFAULT NULL,
  `c_bit` bit(3) DEFAULT b'101',
  `c_date` date DEFAULT NULL,
  `c_datetime` datetime(6) DEFAULT NULL,
  `c_timestamp` timestamp NULL DEFAULT NULL,
  `c_time` time DEFAULT NULL,
  `c_year` year(4) DEFAULT NULL,
  `c_char` char(3) DEFAULT NULL,
  `c_varchar` varchar(10) DEFAULT NULL,
  `c_binary` binary(16) DEFAULT NULL,
  `c_varbinary` varbinary(16) DEFAULT NULL,
  `c_tinyblob` tinyblob DEFAULT NULL,
  `c_blob` blob DEFAULT NULL,
  `c_mediumblob` mediumblob DEFAULT NULL,
  `c_longblob` longblob DEFAULT NULL,
  `c_tinytext` tinytext DEFAULT NULL,
  `c_text` text DEFAULT NULL,
  `c_mediumtext` mediumtext DEFAULT NULL,
  `c_longtext` longtext DEFAULT NULL,
  `c_json` longtext CHARACTER SET utf8mb4 COLLATE utf8mb4_bin DEFAULT json_array(1,'2;3') CHECK (json_valid(`c_json`)),
  `c_inet6` inet6 DEFAULT NULL,
  `c_geometry` geometry DEFAULT NULL,
  `c_point` point NOT NULL,
  `c_linestring` linestring DEFAULT NULL,
  `c_polygon` polygon DEFAULT NULL,
  `c_multipoint` multipoint DEFAULT NULL,
  `c_multilinestring` multilinestring DEFAULT NULL,
  `c_multipolygon` multipolygon DEFAULT NULL,
  `c_geometrycollection` geometrycollection DEFAULT NULL,
  SPATIAL KEY `all_types_point` (`c_point`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci ROW_FORMAT=DYNAMIC;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Table structure for table `events`
--

DROP TABLE IF EXISTS `events`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `events` (
  `org_id` varchar(64) NOT NULL,
  `id` bigint(20) NOT NULL,
  `created_at` datetime NOT NULL,
  PRIMARY KEY (`org_id`,`id`,`created_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci
 PARTITION BY RANGE  COLUMNS(`created_at`)
(PARTITION `p2026_01` VALUES LESS THAN ('2026-02-01') ENGINE = InnoDB,
 PARTITION `p2026_02` VALUES LESS THAN (MAXVALUE) ENGINE = InnoDB);
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Table structure for table `plans`
--

DROP TABLE IF EXISTS `plans`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `plans` (
  `code` varchar(20) NOT NULL,
  `price` decimal(10,2) NOT NULL DEFAULT 9.90,
  PRIMARY KEY (`code`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Table structure for table `seats`
--

DROP TABLE IF EXISTS `seats`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `seats` (
  `org_id` varchar(64) NOT NULL,
  `team_id` bigint(20) unsigned NOT NULL,
  `user_id` char(36) NOT NULL,
  `plan_code` varchar(20) NOT NULL DEFAULT 'basic',
  `month` date NOT NULL,
  `note` text DEFAULT NULL,
  PRIMARY KEY (`org_id`,`team_id`,`user_id`,`month`),
  KEY `seats_user_fk` (`org_id`,`user_id`),
  KEY `seats_plan_fk` (`plan_code`),
  CONSTRAINT `seats_plan_fk` FOREIGN KEY (`plan_code`) REFERENCES `plans` (`code`),
  CONSTRAINT `seats_team_fk` FOREIGN KEY (`org_id`, `team_id`) REFERENCES `teams` (`org_id`, `id`) ON DELETE CASCADE,
  CONSTRAINT `seats_user_fk` FOREIGN KEY (`org_id`, `user_id`) REFERENCES `users` (`org_id`, `id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Table structure for table `teams`
--

DROP TABLE IF EXISTS `teams`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `teams` (
  `org_id` varchar(64) NOT NULL,
  `id` bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  `name` varchar(255) NOT NULL DEFAULT 'NOT NULL; it''s a "default"' COMMENT 'a; b, (c',
  `settings` longtext CHARACTER SET utf8mb4 COLLATE utf8mb4_bin DEFAULT NULL CHECK (json_valid(`settings`)),
  PRIMARY KEY (`org_id`,`id`),
  UNIQUE KEY `teams_id` (`id`),
  CONSTRAINT `teams_name_check` CHECK (char_length(`name`) < 200)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci COMMENT='it''s; a table';
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Table structure for table `users`
--

DROP TABLE IF EXISTS `users`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `users` (
  `org_id` varchar(64) NOT NULL,
  `id` char(36) NOT NULL DEFAULT uuid(),
  `email` varchar(320) CHARACTER SET latin1 COLLATE latin1_bin DEFAULT NULL,
  `displayName` varchar(100) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin DEFAULT NULL,
  `plan` enum('basic','it''s, complicated','café','a;b','x\\y') NOT NULL DEFAULT 'basic',
  `flags` set('a','b (c)','d''e') DEFAULT NULL,
  `email_length` int(11) GENERATED ALWAYS AS (char_length(`email`)) STORED,
  `email_upper` varchar(320) GENERATED ALWAYS AS (ucase(`email`)) VIRTUAL,
  `score` int(11) NOT NULL DEFAULT (4 + 1) CHECK (`score` > 5 - -1),
  `created_at` timestamp(3) NOT NULL DEFAULT current_timestamp(3) ON UPDATE current_timestamp(3),
  PRIMARY KEY (`org_id`,`id`),
  KEY `users_email` (`email`(10)),
  FULLTEXT KEY `users_name` (`displayName`),
  CONSTRAINT `CONSTRAINT_1` CHECK (`score` < 1000)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Current Database: `appdb`
--

USE `appdb`;

--
-- Final view structure for view `active_seats`
--

/*!50001 DROP VIEW IF EXISTS `active_seats`*/;
/*!50001 SET @saved_cs_client          = @@character_set_client */;
/*!50001 SET @saved_cs_results         = @@character_set_results */;
/*!50001 SET @saved_col_connection     = @@collation_connection */;
/*!50001 SET character_set_client      = utf8mb4 */;
/*!50001 SET character_set_results     = utf8mb4 */;
/*!50001 SET collation_connection      = utf8mb4_uca1400_ai_ci */;
/*!50001 CREATE ALGORITHM=UNDEFINED */
/*!50013 DEFINER=`root`@`localhost` SQL SECURITY DEFINER */
/*!50001 VIEW `active_seats` AS select `seats`.`org_id` AS `org_id`,`seats`.`team_id` AS `team_id` from `seats` where `seats`.`note` is null */;
/*!50001 SET character_set_client      = @saved_cs_client */;
/*!50001 SET character_set_results     = @saved_cs_results */;
/*!50001 SET collation_connection      = @saved_col_connection */;
/*!40103 SET TIME_ZONE=@OLD_TIME_ZONE */;

/*!40101 SET SQL_MODE=@OLD_SQL_MODE */;
/*!40014 SET FOREIGN_KEY_CHECKS=@OLD_FOREIGN_KEY_CHECKS */;
/*!40014 SET UNIQUE_CHECKS=@OLD_UNIQUE_CHECKS */;
/*!40101 SET CHARACTER_SET_CLIENT=@OLD_CHARACTER_SET_CLIENT */;
/*!40101 SET CHARACTER_SET_RESULTS=@OLD_CHARACTER_SET_RESULTS */;
/*!40101 SET COLLATION_CONNECTION=@OLD_COLLATION_CONNECTION */;
/*M!100616 SET NOTE_VERBOSITY=@OLD_NOTE_VERBOSITY */;

-- Dump completed on 2026-12-30  7:04:37
