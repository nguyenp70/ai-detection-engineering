SELECT * FROM events WHERE Channel ILIKE 'Security' ESCAPE '\' AND (EventID=1102 AND SourceName ILIKE 'Microsoft-Windows-Eventlog' ESCAPE '\')
