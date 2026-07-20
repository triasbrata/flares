CREATE TABLE `oauth_flow` (
	`id` text PRIMARY KEY NOT NULL,
	`provider` text NOT NULL,
	`redirectTo` text NOT NULL,
	`codeChallenge` text,
	`codeChallengeMethod` text,
	`authCode` text,
	`sessionId` text,
	`consumedAt` integer,
	`expiresAt` integer NOT NULL,
	`createdAt` integer NOT NULL
);
--> statement-breakpoint
CREATE UNIQUE INDEX `oauth_flow_auth_code_unique` ON `oauth_flow` (`authCode`);