ContractDeployedEvent = LogEvent(
    "ContractDeployed",
    {
        "name": {"type": str, "idx": True},
        "owner": str,
        "developer": {"type": str, "idx": True},
    },
)

ContractOwnerChangedEvent = LogEvent(
    "ContractOwnerChanged",
    {
        "contract": {"type": str, "idx": True},
        "previous_owner": str,
        "new_owner": {"type": str, "idx": True},
    },
)


# Match the VM's Unicode whitespace set. Checking the edges avoids paying
# for a full strip on every handoff in a batch. Never rewrite an address.
WHITESPACE = (
    "\t\n\x0b\x0c\r\x1c\x1d\x1e\x1f \x85\xa0\u1680"
    "\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a"
    "\u2028\u2029\u202f\u205f\u3000"
)


@export
def submit_contract(
    name: str,
    code: str,
    owner: str = None,
    constructor_args: dict = None,
):
    assert isinstance(name, str) and name, (
        "Contract name must be a non-empty string!"
    )
    if ctx.caller != "sys":
        assert name.startswith("con_"), "Contract must start with con_!"

    assert len(name) <= 64, "Contract name length exceeds 64 characters!"
    assert name[0] in "abcdefghijklmnopqrstuvwxyz", (
        "Contract name must start with a lowercase ASCII letter!"
    )

    # Stripping the allowed characters leaves nothing only for a valid name.
    assert not name.strip("abcdefghijklmnopqrstuvwxyz0123456789_"), (
        "Contract name must contain only lowercase ASCII letters, digits, "
        "and underscores!"
    )

    assert owner is None or (
        isinstance(owner, str)
        and owner
        and owner[0] not in WHITESPACE
        and owner[-1] not in WHITESPACE
    ), "Owner must be None or a non-empty string without surrounding whitespace!"
    assert isinstance(code, str) and code, (
        "Contract source code must be a non-empty string!"
    )

    Contract.deploy(
        name=name,
        code=code,
        owner=owner,
        constructor_args=constructor_args,
        developer=ctx.caller,
        deployer=ctx.caller,
        initiator=ctx.signer,
    )
    ContractDeployedEvent(
        {
            "name": name,
            "owner": owner or "",
            "developer": ctx.caller,
        }
    )


def require_reward_account(account: str):
    # Match currency.validate_account even in a standalone VM without currency.
    assert isinstance(account, str) and account, (
        "New developer must be a non-empty string!"
    )
    assert ":" not in account and "." not in account, (
        "Developer contains a reserved storage separator."
    )
    assert len(account.encode("utf-8")) <= 511 - len("currency.balances:"), (
        "Developer exceeds the balance key limit."
    )
    key = account.strip()
    if len(key) == 64 and account != key.lower():
        for character in key:
            if character not in "0123456789abcdefABCDEF":
                return
        assert False, "Hex developer must be a canonical lowercase 64-hex key."


@export
def change_developer(contract: str, new_developer: str):
    assert isinstance(contract, str) and contract, (
        "Contract must be a non-empty string!"
    )

    assert ctx.caller == Contract.get_info(contract)["developer"], (
        "Sender is not current developer!"
    )
    require_reward_account(new_developer)
    Contract.set_developer(contract, new_developer)


@export
def change_owner(contract: str, new_owner: str):
    assert isinstance(contract, str) and contract, (
        "Contract must be a non-empty string!"
    )
    assert (
        isinstance(new_owner, str)
        and new_owner
        and new_owner[0] not in WHITESPACE
        and new_owner[-1] not in WHITESPACE
    ), "New owner must be a non-empty string without surrounding whitespace!"

    current_owner = importlib.owner_of(contract)
    assert current_owner, "Contract has no runtime owner!"
    assert ctx.caller == current_owner, "Sender is not current owner!"

    Contract.set_owner(contract, new_owner)
    ContractOwnerChangedEvent(
        {
            "contract": contract,
            "previous_owner": current_owner,
            "new_owner": new_owner,
        }
    )
