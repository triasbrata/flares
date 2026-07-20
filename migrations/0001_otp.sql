CREATE TABLE `one_time_token` (
	`id` text PRIMARY KEY NOT NULL,
	`userId` text NOT NULL,
	`email` text NOT NULL,
	`tokenHash` text NOT NULL,
	`type` text NOT NULL,
	`redirectTo` text,
	`expiresAt` integer NOT NULL,
	`consumedAt` integer,
	`createdAt` integer NOT NULL,
	FOREIGN KEY (`userId`) REFERENCES `user`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE UNIQUE INDEX `one_time_token_hash_unique` ON `one_time_token` (`tokenHash`);--> statement-breakpoint
CREATE INDEX `one_time_token_email_type_idx` ON `one_time_token` (`email`,`type`);--> statement-breakpoint
CREATE INDEX `one_time_token_userId_idx` ON `one_time_token` (`userId`);