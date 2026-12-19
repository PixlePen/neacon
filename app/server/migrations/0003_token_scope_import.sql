-- Neacon Server 0.8.1: Token-Umfang „import“ (Hosts aus Netzwerkscans anlegen, nichts ändern/löschen)
ALTER TABLE api_tokens DROP CONSTRAINT IF EXISTS api_tokens_scope_check;
ALTER TABLE api_tokens ADD CONSTRAINT api_tokens_scope_check CHECK (scope IN ('read', 'check', 'import'));
