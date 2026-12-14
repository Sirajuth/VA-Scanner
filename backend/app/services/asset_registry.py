"""Asset auto-registration for campaign targets.

Campaign targets entered as ``"NAME":"TARGET"`` bulk lines are integrated with
the Asset registry here, in the backend. A submitted target is matched against
existing Assets on BOTH the supplied name and the target value; only targets
that match no existing Asset create a new one. This keeps the Assets page and
the campaign targets a single, consistent source of truth without creating a
parallel registry.

Duplicate detection is best-effort under concurrency: the Assets table has no
unique constraint on ``identifier`` (two web apps on one host, or a host that is
also scanned as a domain, are legitimately distinct), so we cannot rely on a
database constraint alone. Instead we:

* resolve every candidate identity in a single query set per campaign creation;
* re-check for a matching Asset immediately before each insert, inside the same
  transaction as the Campaign and its targets, so a rollback discards any Asset
  created for a campaign that fails to commit.
"""

from __future__ import annotations

from typing import Iterable

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.models.asset import Asset, AssetType
from app.services.validators import canonical_identity, canonical_name_key, classify_target

# Target kind -> Asset.asset_type for a newly created Asset.
_KIND_TO_ASSET_TYPE = {
    "ip": AssetType.HOST,
    "cidr": AssetType.IP_RANGE,
    "hostname": AssetType.DOMAIN,
    "url": AssetType.WEB_APPLICATION,
}


def _asset_matches(asset: Asset, name_key: str, identity_key: str) -> bool:
    """Return True if ``asset`` is the same record as the submitted target.

    Compares the submitted target value against the Asset identifier AND the
    supplied name against the Asset name, using canonical identity matching so
    cosmetic differences (URL scheme/host case, trailing slash, IP form) do not
    create a duplicate.
    """

    if identity_key and canonical_identity(asset.identifier) == identity_key:
        return True
    if name_key and canonical_name_key(asset.name) == name_key:
        return True
    return False


def resolve_assets_for_targets(
    db: Session, entries: Iterable[tuple[str, str]]
) -> dict[tuple[str, str], Asset]:
    """Return, for each ``(name, target)`` entry, the matching or new Asset.

    Existing Assets are reused (never duplicated). Only entries that match no
    existing Asset - by name or by canonical target identity - get a newly
    created Asset, which is added to ``db`` but NOT committed: the caller owns
    the transaction so a Campaign failure rolls the new Asset back with it.
    """

    entries = [(name, target) for name, target in entries]
    if not entries:
        return {}

    # Pre-compute canonical keys and gather all identity/name candidates so we
    # can resolve existing Assets in a bounded number of queries.
    prepared: list[tuple[str, str, str, str]] = []
    identity_keys: set[str] = set()
    name_keys: set[str] = set()
    for name, target in entries:
        name_key = canonical_name_key(name)
        identity_key = canonical_identity(target)
        prepared.append((name, target, name_key, identity_key))
        if identity_key:
            identity_keys.add(identity_key)
        if name_key:
            name_keys.add(name_key)

    existing = db.scalars(select(Asset)).all()
    by_identity: dict[str, Asset] = {}
    by_name: dict[str, Asset] = {}
    for asset in existing:
        ident = canonical_identity(asset.identifier)
        if ident and ident not in by_identity:
            by_identity[ident] = asset
        nkey = canonical_name_key(asset.name)
        if nkey and nkey not in by_name:
            by_name[nkey] = asset

    resolved: dict[tuple[str, str], Asset] = {}
    for name, target, name_key, identity_key in prepared:
        match = None
        if identity_key and identity_key in by_identity:
            match = by_identity[identity_key]
        elif name_key and name_key in by_name:
            match = by_name[name_key]
        if match is not None:
            resolved[(name, target)] = match
            continue

        kind, ok, _msg = classify_target(target)
        asset_type = _KIND_TO_ASSET_TYPE.get(kind, AssetType.HOST) if ok else AssetType.HOST
        new_asset = Asset(
            name=name or target,
            asset_type=asset_type,
            identifier=target,
        )
        db.add(new_asset)
        # Flush so the Asset has an id for the CampaignTarget association, while
        # staying inside the caller's transaction (no commit here).
        db.flush()
        resolved[(name, target)] = new_asset
        if identity_key:
            by_identity.setdefault(identity_key, new_asset)
        if name_key:
            by_name.setdefault(name_key, new_asset)

    return resolved


def resolve_single_target_asset(
    db: Session, *, name: str, target: str
) -> Asset:
    """Return the existing Asset matching ``(name, target)`` or a new one.

    Used by the add-targets and bulk-add endpoints. Creates the Asset inside the
    caller's transaction (flush, no commit) and holds the same advisory lock as
    campaign creation so concurrent submissions cannot create duplicates.
    """

    from sqlalchemy import text as sa_text

    db.execute(sa_text("SELECT pg_advisory_xact_lock(hashtext('asset_registry'))"))
    resolved = resolve_assets_for_targets(db, [(name, target)])
    return resolved[(name, target)]
