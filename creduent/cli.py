import os
import sys
import argparse
import json
import yaml

from creduent.sign import generate_keys, sign
from creduent.discovery import discover
from creduent.verify import verify
from creduent.protocol import (
    install_protocol_handler,
    uninstall_protocol_handler,
    get_protocol_status,
    open_resolver_in_browser,
    normalize_creduent_uri,
)


def cmd_init(args):
    """Scaffolds a new agent.yaml CRD."""
    if os.path.exists("agent.yaml"):
        print("Error: agent.yaml already exists in the current directory.")
        sys.exit(1)

    crd = {
        "apiVersion": "creduent.idevsec.com/v1.1",
        "kind": "Agent",
        "metadata": {
            "agent_id": "creduent://namespace/my_agent",
            "owner": "mailto:admin@namespace.com",
            "endpoint": "https://api.namespace.com",
        },
        "spec": {
            "capabilities": [
                "public_capability_1",
                {
                    "name": "private_capability",
                    "schema": "https://api.namespace.com/openapi.json",
                },
            ]
        },
    }

    with open("agent.yaml", "w") as f:
        yaml.dump(crd, f, default_flow_style=False, sort_keys=False)

    print("Successfully created agent.yaml")


def cmd_keygen(args):
    """Generates an Ed25519 keypair and saves it to .creduent/keys/."""
    keys_dir = os.path.join(".creduent", "keys")
    os.makedirs(keys_dir, exist_ok=True)

    priv_path = os.path.join(keys_dir, "private.pem")
    pub_path = os.path.join(keys_dir, "public.pub")

    if os.path.exists(priv_path):
        print(f"Error: Key already exists at {priv_path}")
        sys.exit(1)

    priv_pem, pub_str = generate_keys()

    with open(priv_path, "w") as f:
        f.write(priv_pem)
    try:
        os.chmod(priv_path, 0o600)
    except Exception:
        pass

    with open(pub_path, "w") as f:
        f.write(pub_str)

    # Create a .gitignore so keys are not committed
    gitignore_path = os.path.join(".creduent", ".gitignore")
    if not os.path.exists(gitignore_path):
        with open(gitignore_path, "w") as f:
            f.write("keys/\n")

    print(f"Successfully generated keys in {keys_dir}")
    print(f"Public Key: {pub_str}")


def cmd_build(args):
    """Compiles agent.yaml and the local private key into a signed agent.json."""
    if not os.path.exists("agent.yaml"):
        print("Error: agent.yaml not found. Run 'creduent init' first.")
        sys.exit(1)

    with open("agent.yaml", "r") as f:
        crd = yaml.safe_load(f)

    if crd.get("kind") != "Agent":
        print("Error: agent.yaml is not of kind: Agent")
        sys.exit(1)

    # Construct the base draft
    metadata = crd.get("metadata", {})
    spec = crd.get("spec", {})

    draft = {
        "version": crd.get("apiVersion", "1.1").split("/")[-1].replace("v", ""),
        "agent_id": metadata.get("agent_id", ""),
        "owner": metadata.get("owner", ""),
        "endpoint": metadata.get("endpoint", ""),
        "capabilities": spec.get("capabilities", []),
    }

    # Get the private key (from env var or local file)
    priv_pem = None
    pub_str = None

    env_key = os.environ.get("CREDUENT_PRIVATE_KEY")
    if env_key:
        priv_pem = env_key
        # We also need the public key. If using env_key, we might need to derive it.
        # For simplicity in this build command, we'll try to load public.pub if it exists,
        # otherwise we'll regenerate the public key from the private key if needed.
        # But for the SDK sign(), we actually don't pass public_key, sign() doesn't derive it?
        # Oh, sign() needs the document to already have public_key or keys set!
        # So we MUST derive or read the public key.
        from cryptography.hazmat.primitives.serialization import load_pem_private_key
        import base64
        from cryptography.hazmat.primitives.asymmetric import ed25519
        from cryptography.hazmat.primitives import serialization

        try:
            sk = load_pem_private_key(priv_pem.encode("utf-8"), password=None)
            pk = sk.public_key()
            pk_bytes = pk.public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            )
            pub_str = "ed25519:" + base64.b64encode(pk_bytes).decode("utf-8")
        except Exception as e:
            print(f"Error parsing CREDUENT_PRIVATE_KEY: {e}")
            sys.exit(1)
    else:
        # Load from file
        priv_path = os.path.join(".creduent", "keys", "private.pem")
        pub_path = os.path.join(".creduent", "keys", "public.pub")
        if not os.path.exists(priv_path):
            print(
                "Error: No private key found. Run 'creduent keygen' or set CREDUENT_PRIVATE_KEY."
            )
            sys.exit(1)

        with open(priv_path, "r") as f:
            priv_pem = f.read()

        if os.path.exists(pub_path):
            with open(pub_path, "r") as f:
                pub_str = f.read().strip()
        else:
            # Derive
            from cryptography.hazmat.primitives.serialization import (
                load_pem_private_key,
            )
            import base64
            from cryptography.hazmat.primitives.asymmetric import ed25519
            from cryptography.hazmat.primitives import serialization

            sk = load_pem_private_key(priv_pem.encode("utf-8"), password=None)
            pk = sk.public_key()
            pk_bytes = pk.public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            )
            pub_str = "ed25519:" + base64.b64encode(pk_bytes).decode("utf-8")

    # Add keys to draft
    draft["keys"] = [
        {"id": "key1", "type": "ed25519", "public_key": pub_str, "status": "active"}
    ]

    # Sign
    try:
        signed_doc = sign(draft, priv_pem)
    except Exception as e:
        print(f"Error signing document: {e}")
        sys.exit(1)

    with open("agent.json", "w") as f:
        json.dump(signed_doc, f, indent=2)

    print("Successfully built and signed agent.json")


def cmd_discover(args):
    """Discovers capabilities of a target agent."""
    target = args.target
    my_agent_id = args.as_agent

    priv_pem = None
    if my_agent_id:
        if args.key and os.path.exists(args.key):
            with open(args.key, "r") as f:
                priv_pem = f.read()
        else:
            env_key = os.environ.get("CREDUENT_PRIVATE_KEY")
            if env_key:
                priv_pem = env_key
            else:
                priv_path = os.path.join(".creduent", "keys", "private.pem")
                if os.path.exists(priv_path):
                    with open(priv_path, "r") as f:
                        priv_pem = f.read()
                else:
                    local_pem_path = "./private_key.pem"
                    if os.path.exists(local_pem_path):
                        with open(local_pem_path, "r") as f:
                            priv_pem = f.read()
                    else:
                        if getattr(args, "json", False):
                            print(json.dumps({"success": False, "error": "No private key found."}))
                            sys.exit(1)
                        print(
                            "Error: --as requires a private key in --key, .creduent/keys/, ./private_key.pem or CREDUENT_PRIVATE_KEY env var."
                        )
                        sys.exit(1)

    result = discover(target, my_agent_id, priv_pem)

    if getattr(args, "json", False):
        out = {
            "target_agent_id": result.target_agent_id,
            "endpoint": result.endpoint,
            "authenticated": result.authenticated,
            "capabilities": result.capabilities,
        }
        if result.error:
            out["error"] = result.error
        print(json.dumps(out))
        return

    print(f"Target Agent: {result.target_agent_id}")
    print(f"Endpoint: {result.endpoint}")
    print(f"Authenticated: {result.authenticated}")
    if result.error:
        print(f"Error: {result.error}")
    print("Capabilities:")
    for cap in result.capabilities:
        if isinstance(cap, dict):
            print(f"  - {cap.get('name')}: {cap.get('schema')}")
        else:
            print(f"  - {cap}")


def cmd_renew(args):
    """Renews an agent's attestation."""
    agent_id = args.agent
    days = args.days

    registry_url = os.environ.get(
        "CREDUENT_REGISTRY_URL", "https://creduent.idevsec.com"
    )

    priv_pem = None
    if args.key and os.path.exists(args.key):
        with open(args.key, "r") as f:
            priv_pem = f.read()
    else:
        env_key = os.environ.get("CREDUENT_PRIVATE_KEY")
        if env_key:
            priv_pem = env_key
        else:
            local_pem_path = "./private_key.pem"
            if os.path.exists(local_pem_path):
                with open(local_pem_path, "r") as f:
                    priv_pem = f.read()
            else:
                dot_pem_path = os.path.join(".creduent", "keys", "private.pem")
                if os.path.exists(dot_pem_path):
                    with open(dot_pem_path, "r") as f:
                        priv_pem = f.read()

    if not priv_pem:
        if getattr(args, "json", False):
            print(json.dumps({"success": False, "error": "No private key found."}))
            sys.exit(1)
        print(
            "Error: No private key found. Use --key, set CREDUENT_PRIVATE_KEY, or place private_key.pem in the current folder."
        )
        sys.exit(1)

    from datetime import datetime, timedelta, timezone

    new_expires_dt = datetime.now(timezone.utc) + timedelta(days=days)
    new_expires_at = new_expires_dt.isoformat(timespec="seconds").replace("+00:00", "Z")

    from creduent.renew import renew as sdk_renew

    try:
        result = sdk_renew(agent_id, new_expires_at, priv_pem, registry_url)
        if result.success:
            if getattr(args, "json", False):
                print(json.dumps({"success": True, "attestation": result.attestation}))
                return
            print("Successfully renewed agent attestation:")
            print(json.dumps(result.attestation, indent=2))
        else:
            if getattr(args, "json", False):
                print(json.dumps({"success": False, "error": result.error}))
                sys.exit(1)
            print(f"Error: {result.error}")
            sys.exit(1)
    except Exception as e:
        if getattr(args, "json", False):
            print(json.dumps({"success": False, "error": str(e)}))
            sys.exit(1)
        print(f"Error during renewal: {e}")
        sys.exit(1)


def cmd_webhook(args):
    """Manages webhooks (register or query)."""
    subcommand = args.webhook_command
    agent_id = args.agent
    registry_url = os.environ.get(
        "CREDUENT_REGISTRY_URL", "https://creduent.idevsec.com"
    )

    if subcommand == "register":
        url = args.url
        priv_pem = None
        if args.key and os.path.exists(args.key):
            with open(args.key, "r") as f:
                priv_pem = f.read()
        else:
            env_key = os.environ.get("CREDUENT_PRIVATE_KEY")
            if env_key:
                priv_pem = env_key
            else:
                local_pem_path = "./private_key.pem"
                if os.path.exists(local_pem_path):
                    with open(local_pem_path, "r") as f:
                        priv_pem = f.read()
                else:
                    dot_pem_path = os.path.join(".creduent", "keys", "private.pem")
                    if os.path.exists(dot_pem_path):
                        with open(dot_pem_path, "r") as f:
                            priv_pem = f.read()

        if not priv_pem:
            if getattr(args, "json", False):
                print(json.dumps({"success": False, "error": "No private key found."}))
                sys.exit(1)
            print(
                "Error: No private key found. Use --key, set CREDUENT_PRIVATE_KEY, or place private_key.pem in the current folder."
            )
            sys.exit(1)

        from creduent.webhook import register_webhook as sdk_register_webhook

        try:
            result = sdk_register_webhook(agent_id, url, priv_pem, registry_url)
            if result.success:
                if getattr(args, "json", False):
                    print(json.dumps({
                        "success": True,
                        "agent_id": result.agent_id,
                        "webhook_url": result.webhook_url
                    }))
                    return
                print("Successfully registered webhook URL:")
                print(f"  Agent ID:    {result.agent_id}")
                print(f"  Webhook URL: {result.webhook_url}")
            else:
                if getattr(args, "json", False):
                    print(json.dumps({"success": False, "error": result.error}))
                    sys.exit(1)
                print(f"Error: {result.error}")
                sys.exit(1)
        except Exception as e:
            if getattr(args, "json", False):
                print(json.dumps({"success": False, "error": str(e)}))
                sys.exit(1)
            print(f"Error during webhook registration: {e}")
            sys.exit(1)

    elif subcommand == "query":
        from creduent.webhook import query_webhook as sdk_query_webhook

        try:
            result = sdk_query_webhook(agent_id, registry_url)
            if result.success:
                if getattr(args, "json", False):
                    print(json.dumps({
                        "success": True,
                        "agent_id": result.agent_id,
                        "webhook_url": result.webhook_url
                    }))
                    return
                print("Registered webhook:")
                print(f"  Agent ID:    {result.agent_id}")
                print(f"  Webhook URL: {result.webhook_url}")
            else:
                if getattr(args, "json", False):
                    print(json.dumps({"success": False, "error": result.error}))
                    sys.exit(1)
                print(f"Error: {result.error}")
                sys.exit(1)
        except Exception as e:
            if getattr(args, "json", False):
                print(json.dumps({"success": False, "error": str(e)}))
                sys.exit(1)
            print(f"Error during webhook query: {e}")
            sys.exit(1)


def main():
    parser = argparse.ArgumentParser(
        description="Creduent CLI v2 - Agent identity and capability management."
    )
    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    # Init
    parser_init = subparsers.add_parser("init", help="Scaffold a new agent.yaml")
    parser_init.add_argument("--json", action="store_true", help="Output in JSON format")

    # Keygen
    parser_keygen = subparsers.add_parser("keygen", help="Generate Ed25519 keys locally")
    parser_keygen.add_argument("--json", action="store_true", help="Output in JSON format")

    # Build
    parser_build = subparsers.add_parser("build", help="Compile agent.yaml to a signed agent.json")
    parser_build.add_argument("--json", action="store_true", help="Output in JSON format")

    # Discover
    parser_discover = subparsers.add_parser(
        "discover", help="Discover an agent's capabilities"
    )
    parser_discover.add_argument(
        "target", help="The target agent URI (e.g., creduent://idevsec/steward)"
    )
    parser_discover.add_argument(
        "--as", dest="as_agent", help="Perform authenticated discovery as this agent_id"
    )
    parser_discover.add_argument("--key", help="Path to Ed25519 private key file")
    parser_discover.add_argument("--json", action="store_true", help="Output in JSON format")

    # Renew
    parser_renew = subparsers.add_parser("renew", help="Renew agent attestation")
    parser_renew.add_argument("--agent", required=True, help="Agent URI to renew")
    parser_renew.add_argument(
        "--days", type=int, default=30, help="Attestation validity in days"
    )
    parser_renew.add_argument("--key", help="Path to Ed25519 private key file")
    parser_renew.add_argument("--json", action="store_true", help="Output in JSON format")

    # Webhook
    parser_webhook = subparsers.add_parser("webhook", help="Manage webhooks")
    webhook_subparsers = parser_webhook.add_subparsers(
        dest="webhook_command", help="Webhook subcommands"
    )

    # Webhook register
    parser_webhook_reg = webhook_subparsers.add_parser(
        "register", help="Register a webhook URL"
    )
    parser_webhook_reg.add_argument("--agent", required=True, help="Agent URI")
    parser_webhook_reg.add_argument(
        "--url", required=True, help="Webhook URL to receive attestation notifications"
    )
    parser_webhook_reg.add_argument("--key", help="Path to Ed25519 private key file")
    parser_webhook_reg.add_argument("--json", action="store_true", help="Output in JSON format")

    # Webhook query
    parser_webhook_query = webhook_subparsers.add_parser(
        "query", help="Query registered webhook URL"
    )
    parser_webhook_query.add_argument("--agent", required=True, help="Agent URI")
    parser_webhook_query.add_argument("--json", action="store_true", help="Output in JSON format")

    # Protocol handler command
    parser_protocol = subparsers.add_parser("protocol", help="Register or inspect OS creduent:// URL handler")
    protocol_sub = parser_protocol.add_subparsers(dest="protocol_action")
    p_install = protocol_sub.add_parser("install", help="Register OS creduent:// URL handler")
    p_install.add_argument("--no-powershell", action="store_true", help="Skip PowerShell $PROFILE hook on Windows")
    p_install.add_argument("--json", action="store_true", help="Output in JSON format")
    p_uninstall = protocol_sub.add_parser("uninstall", help="Remove OS creduent:// URL handler")
    p_uninstall.add_argument("--no-powershell", action="store_true", help="Keep PowerShell $PROFILE hook")
    p_uninstall.add_argument("--json", action="store_true", help="Output in JSON format")
    p_status = protocol_sub.add_parser("status", help="Show OS creduent:// handler status")
    p_status.add_argument("--json", action="store_true", help="Output in JSON format")

    # Open URI command
    parser_open = subparsers.add_parser("open", help="Open a creduent:// URI in the browser resolver")
    parser_open.add_argument("uri", help="Target creduent://, web+creduent://, or domain/agent URI")
    parser_open.add_argument("--cli", action="store_true", help="Verify inline and print JSON instead of opening browser")
    parser_open.add_argument("--base-url", default="https://creduent.idevsec.com", help="Custom resolver base URL")
    parser_open.add_argument("--json", action="store_true", help="Output in JSON format")

    args = parser.parse_args()

    if args.command == "init":
        cmd_init(args)
    elif args.command == "keygen":
        cmd_keygen(args)
    elif args.command == "build":
        cmd_build(args)
    elif args.command == "discover":
        cmd_discover(args)
    elif args.command == "renew":
        cmd_renew(args)
    elif args.command == "webhook":
        cmd_webhook(args)
    elif args.command == "protocol":
        action = getattr(args, "protocol_action", None)
        if action == "install":
            res = install_protocol_handler(powershell=not args.no_powershell)
            if args.json:
                print(json.dumps(res, indent=2))
            else:
                print(f"Creduent protocol handler installed ({res['platform']})")
                for d in res["details"]:
                    print(f"  - {d}")
                if res.get("powershell_hook_installed"):
                    print('  - Run ". $PROFILE" (or open a new terminal) to use bare creduent:// URIs in PowerShell.')
        elif action == "uninstall":
            res = uninstall_protocol_handler(powershell=not args.no_powershell)
            if args.json:
                print(json.dumps(res, indent=2))
            else:
                print(f"Creduent protocol handler removed ({res['platform']})")
                for r in res["removed"]:
                    print(f"  - Removed {r}")
        elif action == "status":
            st = get_protocol_status()
            if args.json:
                print(json.dumps(st, indent=2))
            else:
                print(f"Platform          : {st['platform']}")
                print(f"OS Handler        : {'installed' if st['os_handler_installed'] else 'not installed'}")
                if st.get("os_handler_command"):
                    print(f"Handler Command   : {st['os_handler_command']}")
                if st["platform"] == "win32":
                    print(f"PowerShell Hook   : {'installed' if st.get('powershell_hook_installed') else 'not installed'}")
                    if st.get("powershell_profile_path"):
                        print(f"PowerShell Profile: {st['powershell_profile_path']}")
        else:
            parser_protocol.print_help()
            sys.exit(1)
    elif args.command == "open":
        canonical = normalize_creduent_uri(args.uri)
        if args.cli:
            result = verify(canonical)
            print(json.dumps(result.__dict__, default=str, indent=2))
        else:
            opened_url = open_resolver_in_browser(canonical, base_url=args.base_url)
            if args.json:
                print(json.dumps({"uri": canonical, "resolver_url": opened_url}, indent=2))
            else:
                print(f"Opened {canonical} -> {opened_url}")
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
