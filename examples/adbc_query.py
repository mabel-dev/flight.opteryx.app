#!/usr/bin/env python3
r"""Query flight.opteryx through the standard ADBC Flight SQL driver.

Unlike examples/query.py, which speaks the protocol by hand, this connects the
way a real client does: `adbc_driver_flightsql` is the same driver pandas,
Polars and notebooks use, and nothing here is specific to flight.opteryx
except the URL. It exercises what such a client does on connect and query:

  - `adbc_get_objects` -- catalog/schema/table introspection, as a BI tool
    does when it connects (GetCatalogs, GetDbSchemas, GetTables).
  - `cursor.execute` -- which ADBC routes through a prepared statement
    (CreatePreparedStatement -> CommandPreparedStatementQuery -> DoGet).

The driver is not a service dependency; install it with the `adbc` extra or
on its own:

    uv pip install adbc-driver-flightsql

Usage:
    python examples/adbc_query.py "SELECT * FROM \$planets LIMIT 5" --token "$FLIGHT_TOKEN"

A token is required -- see README.md, "Local development", for how to get one.
The driver warns "Cannot disable autocommit" on connect: expected, the server
is read-only and has no transactions.

Environment variables (used when the matching flag is omitted):
    FLIGHT_SERVER_URL   Same as --url. Defaults to grpc+tls://flight.opteryx.app:443.
    FLIGHT_TOKEN        Same as --token. A bearer JWT; required.
"""

from __future__ import annotations

import argparse
import os
import sys

DEFAULT_SERVER_URL = "grpc+tls://flight.opteryx.app:443"


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Run a SQL query against flight.opteryx via the ADBC Flight SQL driver"
    )
    parser.add_argument("sql", help="SQL query to execute")
    parser.add_argument(
        "--url",
        default=os.environ.get("FLIGHT_SERVER_URL", DEFAULT_SERVER_URL),
        help=f"Flight SQL server URL (default: {DEFAULT_SERVER_URL})",
    )
    parser.add_argument(
        "--token",
        default=os.environ.get("FLIGHT_TOKEN"),
        help="Bearer JWT (required -- no anonymous access; see README.md)",
    )
    args = parser.parse_args()

    if not args.token:
        print(
            "Error: --token (or $FLIGHT_TOKEN) is required -- this service has no "
            'anonymous access. See README.md, "Local development", for how to get one.',
            file=sys.stderr,
        )
        raise SystemExit(1)

    try:
        import adbc_driver_flightsql.dbapi as flightsql
        from adbc_driver_flightsql import DatabaseOptions
        from adbc_driver_manager import Error as AdbcError
    except ImportError:
        print(
            "Error: the ADBC Flight SQL driver is not installed: "
            "uv pip install adbc-driver-flightsql",
            file=sys.stderr,
        )
        raise SystemExit(1)

    try:
        with flightsql.connect(
            args.url,
            db_kwargs={DatabaseOptions.AUTHORIZATION_HEADER.value: f"Bearer {args.token}"},
        ) as conn:
            objects = conn.adbc_get_objects(depth="tables").read_all()
            print(f"Connected: {objects.num_rows} catalog{'s' if objects.num_rows != 1 else ''}")

            with conn.cursor() as cur:
                cur.execute(args.sql)
                table = cur.fetch_arrow_table()
    except AdbcError as exc:
        print(f"Query failed: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc

    print(table)
    print(f"\n({table.num_rows} row{'s' if table.num_rows != 1 else ''})")


if __name__ == "__main__":
    main()
