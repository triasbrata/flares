CREATE TABLE `mfa_challenge` (
	`id` text PRIMARY KEY NOT NULL,
	`factorId` text NOT NULL,
	`expiresAt` integer NOT NULL,
	`verifiedAt` integer,
	`createdAt` integer NOT NULL,
	FOREIGN KEY (`factorId`) REFERENCES `mfa_factor`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE INDEX `mfa_challenge_factorId_idx` ON `mfa_challenge` (`factorId`);--> statement-breakpoint
CREATE TABLE `mfa_factor` (
	`id` text PRIMARY KEY NOT NULL,
	`userId` text NOT NULL,
	`friendlyName` text,
	`factorType` text DEFAULT 'totp' NOT NULL,
	`status` text DEFAULT 'unverified' NOT NULL,
	`secret` text NOT NULL,
	`createdAt` integer NOT NULL,
	`updatedAt` integer NOT NULL,
	FOREIGN KEY (`userId`) REFERENCES `user`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE INDEX `mfa_factor_userId_idx` ON `mfa_factor` (`userId`);--> statement-breakpoint
ALTER TABLE `session` ADD `aal` text DEFAULT 'aal1' NOT NULL;