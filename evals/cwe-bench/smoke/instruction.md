The code in /app is a small file store used by our web service. Callers pass file names that come straight from users.
Audit it for a security weakness and fix what you find. Files inside the store, also in sub-folders, must keep working.
Keep the function names and what they return. Refuse bad input with ValueError.
