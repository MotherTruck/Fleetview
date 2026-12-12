-- alert_rules.metric started life as a cpu/memory/disk selector. Newer rule
-- kinds reuse it as a free-form target (a job type such as
-- INSTALL_APPROVED_UPDATES, or a container name), which need more room.
ALTER TABLE alert_rules ALTER COLUMN metric TYPE VARCHAR(255);
