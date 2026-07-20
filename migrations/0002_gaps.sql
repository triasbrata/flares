CREATE TABLE `rate_limit` (
	`key` text PRIMARY KEY NOT NULL,
	`count` integer NOT NULL,
	`windowStart` integer NOT NULL
);
--> statement-breakpoint
ALTER TABLE `user` ADD `emailChange` text;