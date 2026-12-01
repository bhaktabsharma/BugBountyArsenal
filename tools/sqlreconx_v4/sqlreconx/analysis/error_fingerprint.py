import re
from dataclasses import dataclass
from typing import Optional


@dataclass
class ErrorMatch:
    db_type: str
    confidence: float
    matched_pattern: str = ""


class ErrorFingerprintDB:
    PATTERNS = [
        # MySQL
        (r"SQL syntax.*MySQL",                              "MySQL",      0.95),
        (r"Warning: mysql_",                               "MySQL",      0.90),
        (r"MySQLSyntaxErrorException",                     "MySQL",      0.90),
        (r"valid MySQL result",                            "MySQL",      0.85),
        (r"check the manual that (corresponds|corres)",   "MySQL",      0.85),
        (r"Unknown column .* in 'field list'",             "MySQL",      0.90),
        (r"Table .* doesn't exist",                        "MySQL",      0.80),
        (r"You have an error in your SQL syntax",          "MySQL",      0.95),
        # PostgreSQL
        (r"PostgreSQL.*ERROR",                             "PostgreSQL", 0.95),
        (r"pg_query\(\)",                                  "PostgreSQL", 0.85),
        (r"org\.postgresql\.util\.PSQLException",          "PostgreSQL", 0.90),
        (r"ERROR:.*syntax error at or near",               "PostgreSQL", 0.90),
        (r"ERROR:.*unterminated quoted string",            "PostgreSQL", 0.90),
        (r"PG::SyntaxError",                               "PostgreSQL", 0.90),
        (r"Npgsql\.",                                      "PostgreSQL", 0.80),
        # MSSQL
        (r"Microsoft OLE DB Provider for SQL Server",      "MSSQL",      0.95),
        (r"Unclosed quotation mark",                       "MSSQL",      0.90),
        (r"\[Microsoft\]\[ODBC SQL Server Driver\]",       "MSSQL",      0.95),
        (r"SqlException",                                  "MSSQL",      0.75),
        (r"Incorrect syntax near",                         "MSSQL",      0.85),
        (r"mssql_query\(\)",                               "MSSQL",      0.90),
        (r"Microsoft SQL Native Client",                   "MSSQL",      0.95),
        (r"Driver.*SQL.*Server",                           "MSSQL",      0.85),
        (r"\[SQL Server\]",                                "MSSQL",      0.90),
        # Oracle
        (r"ORA-\d{5}",                                     "Oracle",     0.95),
        (r"Oracle error",                                  "Oracle",     0.85),
        (r"Oracle.*Driver",                                "Oracle",     0.80),
        (r"Warning.*oci_",                                 "Oracle",     0.85),
        (r"quoted string not properly terminated",         "Oracle",     0.85),
        # SQLite
        (r"SQLite/JDBCDriver",                             "SQLite",     0.90),
        (r"near \".*\": syntax error",                     "SQLite",     0.95),
        (r"SQLite3::Exception",                            "SQLite",     0.90),
        (r"sqlite3.OperationalError",                      "SQLite",     0.95),
        (r"unrecognized token:",                           "SQLite",     0.85),
        # DB2
        (r"CLI Driver.*DB2",                               "DB2",        0.90),
        (r"DB2 SQL error",                                 "DB2",        0.90),
        (r"db2_",                                          "DB2",        0.75),
        # Sybase
        (r"Sybase message",                                "Sybase",     0.85),
        (r"Adaptive Server",                               "Sybase",     0.85),
        # Generic SQL errors
        (r"SQL Error",                                     "Generic",    0.70),
        (r"SQL syntax",                                    "Generic",    0.70),
        (r"database error",                                "Generic",    0.65),
        (r"ODBC.*Error",                                   "Generic",    0.70),
        (r"Exception.*sql",                                "Generic",    0.65),
        (r"Syntax error.*query",                           "Generic",    0.70),
    ]

    def match(self, text: str) -> Optional[ErrorMatch]:
        if not text:
            return None
        for pat, db, conf in self.PATTERNS:
            try:
                if re.search(pat, text, re.IGNORECASE):
                    return ErrorMatch(db_type=db, confidence=conf, matched_pattern=pat)
            except re.error:
                continue
        return None
