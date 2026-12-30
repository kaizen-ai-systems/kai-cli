-- MySQL dump 10.13  Distrib 8.0.46, for Linux (aarch64)
--
-- Host: replica.internal    Database: appdb
-- ------------------------------------------------------
-- Server version	8.0.46

/*!40101 SET @OLD_CHARACTER_SET_CLIENT=@@CHARACTER_SET_CLIENT */;
/*!40101 SET @OLD_CHARACTER_SET_RESULTS=@@CHARACTER_SET_RESULTS */;
/*!40101 SET @OLD_COLLATION_CONNECTION=@@COLLATION_CONNECTION */;
/*!50503 SET NAMES utf8mb4 */;
/*!40103 SET @OLD_TIME_ZONE=@@TIME_ZONE */;
/*!40103 SET TIME_ZONE='+00:00' */;
/*!40014 SET @OLD_UNIQUE_CHECKS=@@UNIQUE_CHECKS, UNIQUE_CHECKS=0 */;
/*!40014 SET @OLD_FOREIGN_KEY_CHECKS=@@FOREIGN_KEY_CHECKS, FOREIGN_KEY_CHECKS=0 */;
/*!40101 SET @OLD_SQL_MODE=@@SQL_MODE, SQL_MODE='NO_AUTO_VALUE_ON_ZERO' */;
/*!40111 SET @OLD_SQL_NOTES=@@SQL_NOTES, SQL_NOTES=0 */;

--
-- Table structure for table `users`
--

DROP TABLE IF EXISTS `users`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `users` (
  `org_id` varchar(64) NOT NULL,
  `id` char(36) NOT NULL DEFAULT (uuid()),
  `email` varchar(320) CHARACTER SET latin1 COLLATE latin1_bin DEFAULT NULL,
  `displayName` varchar(100) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin DEFAULT NULL,
  `plan` enum('basic','it''s, complicated','café','a;b','x\\y') NOT NULL DEFAULT 'basic',
  `flags` set('a','b (c)','d''e') DEFAULT NULL,
  `email_length` int GENERATED ALWAYS AS (char_length(`email`)) STORED,
  `email_upper` varchar(320) GENERATED ALWAYS AS (upper(`email`)) VIRTUAL,
  `score` int NOT NULL DEFAULT '5',
  `created_at` timestamp(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
  PRIMARY KEY (`org_id`,`id`),
  KEY `users_email` (`email`(10) DESC),
  FULLTEXT KEY `users_name` (`displayName`),
  CONSTRAINT `users_chk_1` CHECK ((`score` > (5 - -(1)))),
  CONSTRAINT `users_chk_2` CHECK ((`score` < 1000)) /*!80016 NOT ENFORCED */
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Table structure for table `teams`
--

DROP TABLE IF EXISTS `teams`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `teams` (
  `org_id` varchar(64) NOT NULL,
  `id` bigint unsigned NOT NULL AUTO_INCREMENT,
  `name` varchar(255) NOT NULL DEFAULT 'NOT NULL; it''s a "default"' COMMENT 'a; b, (c',
  `settings` json DEFAULT NULL,
  PRIMARY KEY (`org_id`,`id`),
  UNIQUE KEY `teams_id` (`id`),
  CONSTRAINT `teams_name_check` CHECK ((char_length(`name`) < 200))
) ENGINE=InnoDB AUTO_INCREMENT=2 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci COMMENT='it''s; a table';
/*!40101 SET character_set_client = @saved_cs_client */;
/*!80002 ANALYZE TABLE `teams` UPDATE HISTOGRAM ON `name` WITH 16 BUCKETS */;

--
-- Table structure for table `seats`
--

DROP TABLE IF EXISTS `seats`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `seats` (
  `org_id` varchar(64) NOT NULL,
  `team_id` bigint unsigned NOT NULL,
  `user_id` char(36) NOT NULL,
  `plan_code` varchar(20) NOT NULL DEFAULT 'basic',
  `month` date NOT NULL,
  `note` text,
  PRIMARY KEY (`org_id`,`team_id`,`user_id`,`month`),
  KEY `seats_user_fk` (`org_id`,`user_id`),
  KEY `seats_plan_fk` (`plan_code`),
  CONSTRAINT `seats_plan_fk` FOREIGN KEY (`plan_code`) REFERENCES `plans` (`code`),
  CONSTRAINT `seats_team_fk` FOREIGN KEY (`org_id`, `team_id`) REFERENCES `teams` (`org_id`, `id`) ON DELETE CASCADE,
  CONSTRAINT `seats_user_fk` FOREIGN KEY (`org_id`, `user_id`) REFERENCES `users` (`org_id`, `id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40103 SET TIME_ZONE=@OLD_TIME_ZONE */;

/*!40101 SET SQL_MODE=@OLD_SQL_MODE */;
/*!40014 SET FOREIGN_KEY_CHECKS=@OLD_FOREIGN_KEY_CHECKS */;
/*!40014 SET UNIQUE_CHECKS=@OLD_UNIQUE_CHECKS */;
/*!40101 SET CHARACTER_SET_CLIENT=@OLD_CHARACTER_SET_CLIENT */;
/*!40101 SET CHARACTER_SET_RESULTS=@OLD_CHARACTER_SET_RESULTS */;
/*!40101 SET COLLATION_CONNECTION=@OLD_COLLATION_CONNECTION */;
/*!40111 SET SQL_NOTES=@OLD_SQL_NOTES */;

-- Dump completed on 2026-12-30  7:04:20
