"""Explicit native-host lifecycle and private-terminal enrollment courier."""
from __future__ import annotations

import argparse
from functools import partial
import os
from pathlib import Path
import sys


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="operation", required=True)
    for name in ("serve", "daemon", "unlock", "custody", "write-scope"):
        sub = commands.add_parser(name)
        sub.add_argument("--config", type=Path, required=True)
        if name == "unlock":
            sub.add_argument("--create-keystore", action="store_true", help="explicitly create the native credential collection in the private terminal")
    for command in ("session", "init"):
        session = commands.add_parser(command)
        session.add_argument("--state-dir", type=Path, required=True)
        for name in ("keyring-service", "keyring-account", "expected-operator", "network-id", "group-id", "approved-device-profile"):
            session.add_argument("--" + name, required=True)
        session.add_argument("--group-epoch", type=int, required=True)
        session.add_argument("--new-identity", action="store_true", required=command == "init")
    courier = commands.add_parser("courier")
    courier.add_argument("--config", type=Path, required=True)
    courier.add_argument("--request", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        from .service import NativeHostServer, custody, daemon, load_policy, require_scope, run, write_scope
        if args.operation == "serve":
            run(args.config)
        elif args.operation == "daemon":
            daemon(args.config)
        elif args.operation == "custody":
            custody(args.config)
        elif args.operation == "write-scope":
            write_scope(args.config)
        elif args.operation == "unlock":
            from syn.operator.unlock import unlock
            require_scope(args.config)
            load_policy(args.config)
            unlock(create=args.create_keystore)
        elif args.operation == "courier":
            # All enrollment cryptography and native anchors remain in the
            # existing Agent implementation. This profile only changes launch.
            import secrets
            from syn.agent.__main__ import main as agent_command
            from syn.operator.custody import private_read
            from syn.operator.state import write_new
            from syn_client.operator_protocol import canonical, exact, parse
            require_scope(args.config)
            load_policy(args.config)
            frame = exact(parse(private_read(args.request)), {"operation", "payload"}, "native enrollment courier")
            allowed = {"offer", "choose", "prepare", "adopt", "adopt-group", "activate",
                       "prepare-group-rollover", "apply-group-rollover"}
            if frame["operation"] not in allowed:
                raise ValueError("Unknown native enrollment operation")
            payload = args.config.parent / ("courier-" + secrets.token_hex(16) + ".json")
            write_new(payload, canonical(frame["payload"]))
            try:
                command = [frame["operation"], "--config", str(args.config)]
                if frame["operation"] != "prepare-group-rollover":
                    command += ["--request", str(payload)]
                elif frame["payload"] is not None:
                    raise ValueError("Rollover preparation has no parameters")
                return agent_command(command)
            finally:
                payload.unlink()
        else:
            from syn.agent.session import _run_locked
            from syn.operator.custody import _agent_key_lock
            from syn_client.native_host import native_host_status
            os.chdir(os.environ["HOME"])
            observed = require_scope(args.state_dir / "agent.json")
            selected = load_policy(args.state_dir / "agent.json")
            if selected["expected_operator"] != args.expected_operator:
                raise ValueError("Native host policy selects another existing operator")
            if args.operation == "init":
                from syn.agent.device import initialize
                from syn_client.operator_protocol import canonical
                result = initialize(args.state_dir, service=args.keyring_service, account=args.keyring_account,
                    expected_operator=args.expected_operator, network_id=args.network_id, group_id=args.group_id,
                    group_epoch=args.group_epoch, approved_profile=args.approved_device_profile)
                sys.stdout.buffer.write(canonical(result) + b"\n")
                return 0
            with _agent_key_lock(args.state_dir, args.keyring_service, args.keyring_account + ".session"):
                _run_locked(args, observed, server_type=NativeHostServer, serve_module="syn.native_host",
                    status_reader=partial(native_host_status, expected_policy=selected),
                    session_profile="syn.native-host-session/1",
                    child_stderr=sys.stderr if os.environ.get("GITHUB_ACTIONS") == "true" and os.environ.get("SYN_NATIVE_TEST_DIAGNOSTICS") == "1" else -3)
        return 0
    except Exception as error:
        if os.environ.get("GITHUB_ACTIONS") == "true" and os.environ.get("SYN_NATIVE_TEST_DIAGNOSTICS") == "1":
            import json
            import traceback
            print(json.dumps({"profile": "syn.native-host-fixture-diagnostic/1", "error_class": type(error).__name__,
                "frames": [frame.name for frame in traceback.extract_tb(error.__traceback__)]}), file=sys.stderr)
        print("Syn native host refused; reconcile explicit base-OS policy, retained assignment and private custody", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
