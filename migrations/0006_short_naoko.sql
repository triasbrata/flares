CREATE TABLE `rest_policy` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`name` text,
	`tableName` text NOT NULL,
	`operation` text NOT NULL,
	`roles` text DEFAULT 'authenticated' NOT NULL,
	`usingExpr` text,
	`checkExpr` text
);
--> statement-breakpoint
CREATE INDEX `rest_policy_table_idx` ON `rest_policy` (`tableName`);