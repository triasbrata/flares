ALTER TABLE `one_time_token` RENAME COLUMN "email" TO "identifier";--> statement-breakpoint
DROP INDEX `one_time_token_email_type_idx`;--> statement-breakpoint
ALTER TABLE `one_time_token` ADD `channel` text DEFAULT 'email' NOT NULL;--> statement-breakpoint
CREATE INDEX `one_time_token_identifier_type_idx` ON `one_time_token` (`identifier`,`type`);--> statement-breakpoint
ALTER TABLE `user` ADD `phoneChange` text;