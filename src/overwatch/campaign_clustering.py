"""
IOC clustering and campaign attribution engine.

Groups related IOCs into inferred campaign clusters using multi-dimensional
similarity scoring: shared infrastructure (subnet/ASN proximity), overlapping
MITRE techniques, common tags/sources, and temporal co-occurrence.

Pivot analysis reveals the shared attributes that tie cluster members together,
enabling analysts to quickly understand the scope and tactics of a campaign.
"""

from __future__ import annotations

import hashlib
import ipaddress
import uuid
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, FrozenSet, Iterator, List, Optional, Set, Tuple

from overwatch.models import IOC, IOCType, Severity, TLPLevel
from overwatch.threat_graph import (
    GraphBuilder,
    GraphEdge,
    GraphNode,
    NodeType,
    RelationType,
    ThreatGraph,
)


# ---------------------------------------------------------------------------
# Similarity weights (must sum to 1.0)
# ---------------------------------------------------------------------------

_W_TECHNIQUE = 0.30   # shared MITRE ATT&CK techniques
_W_TAG = 0.20         # shared analyst tags
_W_SOURCE = 0.15      # same intelligence source
_W_INFRA = 0.20       # network infrastructure proximity (IP/domain)
_W_TEMPORAL = 0.15    # temporal proximity (first_seen window)


@dataclass
class ClusterMember:
    ioc: IOC
    similarity_to_centroid: float = 0.0


@dataclass
class Campaign:
    """An automatically inferred campaign cluster."""

    campaign_id: str
    name: str
    members: List[ClusterMember] = field(default_factory=list)
    confidence: float = 0.0            # cluster cohesion (0-1)
    pivot_attributes: Dict[str, Any] = field(default_factory=dict)
    attributed_actors: List[str] = field(default_factory=list)
    dominant_techniques: List[str] = field(default_factory=list)
    dominant_tags: List[str] = field(default_factory=list)
    tlp: TLPLevel = TLPLevel.AMBER
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    @property
    def ioc_count(self) -> int:
        return len(self.members)

    @property
    def ioc_types(self) -> Set[str]:
        return {m.ioc.ioc_type.value for m in self.members}

    @property
    def severity_distribution(self) -> Dict[str, int]:
        dist: Dict[str, int] = defaultdict(int)
        for m in self.members:
            dist[m.ioc.severity.value] += 1
        return dict(dist)

    @property
    def max_severity(self) -> Severity:
        if not self.members:
            return Severity.INFO
        order = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]
        seen = {m.ioc.severity for m in self.members}
        for s in order:
            if s in seen:
                return s
        return Severity.INFO

    def to_dict(self) -> Dict[str, Any]:
        return {
            "campaign_id": self.campaign_id,
            "name": self.name,
            "ioc_count": self.ioc_count,
            "confidence": round(self.confidence, 4),
            "max_severity": self.max_severity.value,
            "ioc_types": sorted(self.ioc_types),
            "severity_distribution": self.severity_distribution,
            "dominant_techniques": self.dominant_techniques,
            "dominant_tags": self.dominant_tags,
            "attributed_actors": self.attributed_actors,
            "pivot_attributes": self.pivot_attributes,
            "tlp": self.tlp.value,
            "created_at": self.created_at.isoformat(),
        }


@dataclass
class PivotResult:
    """Result of pivoting on a shared attribute across a cluster."""

    pivot_type: str    # "technique" | "tag" | "source" | "subnet" | "domain_apex"
    pivot_value: str
    matching_ioc_ids: List[str] = field(default_factory=list)
    frequency: int = 0

    @property
    def coverage(self) -> float:
        return self.frequency / max(len(self.matching_ioc_ids), 1)


# ---------------------------------------------------------------------------
# Similarity computation helpers
# ---------------------------------------------------------------------------

def _jaccard(a: FrozenSet, b: FrozenSet) -> float:
    """Jaccard similarity coefficient for two frozensets."""
    if not a and not b:
        return 1.0
    intersection = len(a & b)
    union = len(a | b)
    return intersection / union if union else 0.0


def _extract_domain_apex(value: str) -> str:
    """Extract the registrable domain (apex) from a FQDN."""
    parts = value.rstrip(".").split(".")
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return value


def _network_similarity(ioc_a: IOC, ioc_b: IOC) -> float:
    """
    Compute infrastructure proximity score.
    - IPv4 pairs: /24 subnet match = 1.0, /16 = 0.5, else = 0.0
    - Domain pairs: same apex = 0.8, else = 0.0
    - Mixed IP/domain: 0.0
    """
    if ioc_a.ioc_type == IOCType.IPV4 and ioc_b.ioc_type == IOCType.IPV4:
        try:
            net_a = ipaddress.ip_network(ioc_a.value, strict=False)
            net_b = ipaddress.ip_network(ioc_b.value, strict=False)
            a24 = ipaddress.ip_network(f"{ioc_a.value}/24", strict=False)
            if net_b.overlaps(a24):
                return 1.0
            a16 = ipaddress.ip_network(f"{ioc_a.value}/16", strict=False)
            if net_b.overlaps(a16):
                return 0.5
        except (ValueError, TypeError):
            pass
        return 0.0

    if ioc_a.ioc_type == IOCType.DOMAIN and ioc_b.ioc_type == IOCType.DOMAIN:
        apex_a = _extract_domain_apex(ioc_a.value.lower())
        apex_b = _extract_domain_apex(ioc_b.value.lower())
        return 0.8 if apex_a == apex_b else 0.0

    # URL vs domain - match if URL contains domain
    if ioc_a.ioc_type == IOCType.URL and ioc_b.ioc_type == IOCType.DOMAIN:
        return 0.6 if ioc_b.value.lower() in ioc_a.value.lower() else 0.0
    if ioc_b.ioc_type == IOCType.URL and ioc_a.ioc_type == IOCType.DOMAIN:
        return 0.6 if ioc_a.value.lower() in ioc_b.value.lower() else 0.0

    return 0.0


def _temporal_similarity(ioc_a: IOC, ioc_b: IOC) -> float:
    """
    Score based on how close in time the IOCs were first observed.
    Within 1 day: 1.0 → decreasing to 0.0 at 30 days.
    """
    if ioc_a.first_seen is None or ioc_b.first_seen is None:
        return 0.5  # neutral when timestamps unknown

    diff_seconds = abs((ioc_a.first_seen - ioc_b.first_seen).total_seconds())
    max_window = 30 * 86400  # 30 days
    if diff_seconds >= max_window:
        return 0.0
    return 1.0 - (diff_seconds / max_window)


def ioc_similarity(ioc_a: IOC, ioc_b: IOC) -> float:
    """
    Composite similarity score between two IOCs (range 0.0 \u2013 1.0).

    Weights:
      MITRE technique overlap  30%
      Tag overlap              20%
      Infrastructure proximity 20%
      Source agreement         15%
      Temporal proximity       15%
    """
    techniques_a = frozenset(ioc_a.mitre_techniques)
    techniques_b = frozenset(ioc_b.mitre_techniques)
    technique_score = _jaccard(techniques_a, techniques_b)

    tags_a = frozenset(ioc_a.tags)
    tags_b = frozenset(ioc_b.tags)
    tag_score = _jaccard(tags_a, tags_b)

    source_score = 1.0 if ioc_a.source == ioc_b.source else 0.0

    infra_score = _network_similarity(ioc_a, ioc_b)

    temporal_score = _temporal_similarity(ioc_a, ioc_b)

    return (
        _W_TECHNIQUE * technique_score
        + _W_TAG * tag_score
        + _W_SOURCE * source_score
        + _W_INFRA * infra_score
        + _W_TEMPORAL * temporal_score
    )


# ---------------------------------------------------------------------------
# Union-Find for cluster merging
# ---------------------------------------------------------------------------

class _UnionFind:
    def __init__(self) -> None:
        self._parent: Dict[int, int] = {}
        self._rank: Dict[int, int] = {}

    def find(self, x: int) -> int:
        if x not in self._parent:
            self._parent[x] = x
            self._rank[x] = 0
        if self._parent[x] != x:
            self._parent[x] = self.find(self._parent[x])
        return self._parent[x]

    def union(self, x: int, y: int) -> None:
        rx, ry = self.find(x), self.find(y)
        if rx == ry:
            return
        if self._rank[rx] < self._rank[ry]:
            rx, ry = ry, rx
        self._parent[ry] = rx
        if self._rank[rx] == self._rank[ry]:
            self._rank[rx] += 1

    def groups(self, nodes: List[int]) -> Dict[int, List[int]]:
        result: Dict[int, List[int]] = defaultdict(list)
        for n in nodes:
            result[self.find(n)].append(n)
        return dict(result)


# ---------------------------------------------------------------------------
# Campaign Clustering Engine
# ---------------------------------------------------------------------------

class CampaignClusteringEngine:
    """
    Groups IOCs into inferred campaigns using similarity-based clustering.

    Algorithm:
    1. Build an N\u00d7N pairwise similarity matrix over all IOCs.
    2. Connect pairs with similarity >= threshold using Union-Find.
    3. Each connected component becomes a campaign candidate.
    4. Filter out singletons (min_cluster_size) and low-confidence clusters.
    5. Compute pivot attributes that explain each cluster's cohesion.
    6. Assign auto-generated campaign names based on dominant attributes.
    """

    def __init__(
        self,
        similarity_threshold: float = 0.35,
        min_cluster_size: int = 2,
        min_confidence: float = 0.20,
    ) -> None:
        if not 0.0 <= similarity_threshold <= 1.0:
            raise ValueError("similarity_threshold must be in [0, 1]")
        if min_cluster_size < 2:
            raise ValueError("min_cluster_size must be at least 2")
        self.similarity_threshold = similarity_threshold
        self.min_cluster_size = min_cluster_size
        self.min_confidence = min_confidence

    def cluster(self, iocs: List[IOC]) -> List[Campaign]:
        """
        Cluster a list of IOCs into campaign candidates.

        Returns campaigns sorted by confidence descending.
        """
        if len(iocs) < self.min_cluster_size:
            return []

        n = len(iocs)
        uf = _UnionFind()

        # Similarity matrix pass \u2014 O(n\u00b2) but fine for typical TI volumes (<10k IOCs)
        sim_matrix: Dict[Tuple[int, int], float] = {}
        for i in range(n):
            for j in range(i + 1, n):
                sim = ioc_similarity(iocs[i], iocs[j])
                if sim >= self.similarity_threshold:
                    uf.union(i, j)
                    sim_matrix[(i, j)] = sim

        groups = uf.groups(list(range(n)))

        campaigns: List[Campaign] = []
        for root, member_indices in groups.items():
            if len(member_indices) < self.min_cluster_size:
                continue

            cluster_iocs = [iocs[idx] for idx in member_indices]
            confidence = self._cluster_confidence(cluster_iocs, sim_matrix, member_indices)

            if confidence < self.min_confidence:
                continue

            pivot_attrs = self._compute_pivots(cluster_iocs)
            dominant_techniques = self._dominant_values(
                [t for ioc in cluster_iocs for t in ioc.mitre_techniques], top_n=5
            )
            dominant_tags = self._dominant_values(
                [t for ioc in cluster_iocs for t in ioc.tags], top_n=5
            )
            campaign_name = self._generate_name(cluster_iocs, pivot_attrs)

            # Determine strictest TLP across cluster members
            tlp_order = [TLPLevel.RED, TLPLevel.AMBER, TLPLevel.GREEN, TLPLevel.WHITE]
            cluster_tlps = {ioc.tlp for ioc in cluster_iocs}
            tlp = next((t for t in tlp_order if t in cluster_tlps), TLPLevel.AMBER)

            members = [
                ClusterMember(
                    ioc=ioc,
                    similarity_to_centroid=self._centroid_similarity(ioc, cluster_iocs),
                )
                for ioc in cluster_iocs
            ]

            campaigns.append(Campaign(
                campaign_id=str(uuid.uuid4()),
                name=campaign_name,
                members=members,
                confidence=confidence,
                pivot_attributes=pivot_attrs,
                dominant_techniques=dominant_techniques,
                dominant_tags=dominant_tags,
                tlp=tlp,
            ))

        campaigns.sort(key=lambda c: c.confidence, reverse=True)
        return campaigns

    def pivot_analysis(self, iocs: List[IOC]) -> List[PivotResult]:
        """
        Identify shared attributes across the IOC set without full clustering.
        Useful for quick "what do these IOCs have in common?" analysis.
        """
        results: List[PivotResult] = []

        # Technique pivot
        tech_map: Dict[str, List[str]] = defaultdict(list)
        for ioc in iocs:
            for tech in ioc.mitre_techniques:
                tech_map[tech].append(ioc.id)
        for tech, ids in tech_map.items():
            if len(ids) >= 2:
                results.append(PivotResult(
                    pivot_type="technique",
                    pivot_value=tech,
                    matching_ioc_ids=ids,
                    frequency=len(ids),
                ))

        # Tag pivot
        tag_map: Dict[str, List[str]] = defaultdict(list)
        for ioc in iocs:
            for tag in ioc.tags:
                tag_map[tag].append(ioc.id)
        for tag, ids in tag_map.items():
            if len(ids) >= 2:
                results.append(PivotResult(
                    pivot_type="tag",
                    pivot_value=tag,
                    matching_ioc_ids=ids,
                    frequency=len(ids),
                ))

        # Source pivot
        source_map: Dict[str, List[str]] = defaultdict(list)
        for ioc in iocs:
            source_map[ioc.source].append(ioc.id)
        for source, ids in source_map.items():
            if len(ids) >= 3:
                results.append(PivotResult(
                    pivot_type="source",
                    pivot_value=source,
                    matching_ioc_ids=ids,
                    frequency=len(ids),
                ))

        # Subnet pivot (/24) for IPv4 IOCs
        subnet_map: Dict[str, List[str]] = defaultdict(list)
        for ioc in iocs:
            if ioc.ioc_type == IOCType.IPV4:
                try:
                    net = ipaddress.ip_network(f"{ioc.value}/24", strict=False)
                    subnet_map[str(net)].append(ioc.id)
                except (ValueError, TypeError):
                    pass
        for subnet, ids in subnet_map.items():
            if len(ids) >= 2:
                results.append(PivotResult(
                    pivot_type="subnet",
                    pivot_value=subnet,
                    matching_ioc_ids=ids,
                    frequency=len(ids),
                ))

        # Domain apex pivot
        apex_map: Dict[str, List[str]] = defaultdict(list)
        for ioc in iocs:
            if ioc.ioc_type in (IOCType.DOMAIN, IOCType.URL):
                apex = _extract_domain_apex(ioc.value.lower())
                apex_map[apex].append(ioc.id)
        for apex, ids in apex_map.items():
            if len(ids) >= 2:
                results.append(PivotResult(
                    pivot_type="domain_apex",
                    pivot_value=apex,
                    matching_ioc_ids=ids,
                    frequency=len(ids),
                ))

        results.sort(key=lambda r: r.frequency, reverse=True)
        return results

    def merge_into_graph(
        self, campaigns: List[Campaign], graph: ThreatGraph
    ) -> ThreatGraph:
        """
        Register campaign clusters as Campaign nodes in an existing ThreatGraph,
        connecting each cluster member IOC with PART_OF edges.
        """
        for campaign in campaigns:
            campaign_node_id = f"campaign:{campaign.campaign_id}"
            graph.add_node(GraphNode(
                node_id=campaign_node_id,
                node_type=NodeType.CAMPAIGN,
                label=campaign.name,
                weight=campaign.confidence,
                attributes={
                    "confidence": campaign.confidence,
                    "ioc_count": campaign.ioc_count,
                    "dominant_techniques": campaign.dominant_techniques,
                    "dominant_tags": campaign.dominant_tags,
                    "pivot_attributes": campaign.pivot_attributes,
                },
            ))

            for member in campaign.members:
                ioc_node_id = f"ioc:{member.ioc.fingerprint}"
                if ioc_node_id in graph._nodes:
                    try:
                        graph.add_edge(GraphEdge(
                            source_id=ioc_node_id,
                            target_id=campaign_node_id,
                            relation=RelationType.PART_OF,
                            confidence=member.similarity_to_centroid,
                        ))
                    except ValueError:
                        pass

        return graph

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    def _cluster_confidence(
        self,
        cluster_iocs: List[IOC],
        sim_matrix: Dict[Tuple[int, int], float],
        indices: List[int],
    ) -> float:
        """
        Average pairwise similarity within the cluster, normalized to [0,1].
        Uses only pairs that exceeded the threshold (others assumed at threshold).
        """
        if len(indices) < 2:
            return 0.0

        total = 0.0
        count = 0
        for i in range(len(indices)):
            for j in range(i + 1, len(indices)):
                a, b = indices[i], indices[j]
                key = (min(a, b), max(a, b))
                sim = sim_matrix.get(key, self.similarity_threshold)
                total += sim
                count += 1

        return total / count if count else 0.0

    def _centroid_similarity(self, ioc: IOC, cluster: List[IOC]) -> float:
        """Average similarity of this IOC to all other cluster members."""
        others = [other for other in cluster if other.id != ioc.id]
        if not others:
            return 1.0
        return sum(ioc_similarity(ioc, other) for other in others) / len(others)

    def _compute_pivots(self, cluster_iocs: List[IOC]) -> Dict[str, Any]:
        """Extract the dominant shared attributes for the cluster summary."""
        pivot: Dict[str, Any] = {}

        all_techniques: List[str] = [t for ioc in cluster_iocs for t in ioc.mitre_techniques]
        if all_techniques:
            pivot["shared_techniques"] = self._dominant_values(all_techniques, top_n=3)

        all_tags: List[str] = [t for ioc in cluster_iocs for t in ioc.tags]
        if all_tags:
            pivot["shared_tags"] = self._dominant_values(all_tags, top_n=5)

        sources: List[str] = [ioc.source for ioc in cluster_iocs]
        pivot["sources"] = self._dominant_values(sources, top_n=3)

        # Subnet summary for IP IOCs
        subnets: Set[str] = set()
        for ioc in cluster_iocs:
            if ioc.ioc_type == IOCType.IPV4:
                try:
                    net = ipaddress.ip_network(f"{ioc.value}/24", strict=False)
                    subnets.add(str(net))
                except (ValueError, TypeError):
                    pass
        if subnets:
            pivot["ip_subnets"] = sorted(subnets)

        # Domain apexes
        apexes: Set[str] = set()
        for ioc in cluster_iocs:
            if ioc.ioc_type in (IOCType.DOMAIN, IOCType.URL):
                apexes.add(_extract_domain_apex(ioc.value.lower()))
        if apexes:
            pivot["domain_apexes"] = sorted(apexes)

        pivot["ioc_type_mix"] = sorted({ioc.ioc_type.value for ioc in cluster_iocs})

        return pivot

    @staticmethod
    def _dominant_values(values: List[str], top_n: int = 5) -> List[str]:
        """Return the top-N most frequent values from a list."""
        counts: Dict[str, int] = defaultdict(int)
        for v in values:
            counts[v] += 1
        return [k for k, _ in sorted(counts.items(), key=lambda x: x[1], reverse=True)[:top_n]]

    @staticmethod
    def _generate_name(cluster_iocs: List[IOC], pivot_attrs: Dict[str, Any]) -> str:
        """
        Auto-generate a human-readable campaign name.
        Format: <TECHNIQUE/TAG>-<IOC_TYPE_ABBREV>-<HASH4>
        """
        label_parts: List[str] = []

        techniques = pivot_attrs.get("shared_techniques", [])
        if techniques:
            # Use the last component of T1234.001 style IDs for brevity
            tech = techniques[0].split(".")[-1] if "." in techniques[0] else techniques[0]
            label_parts.append(tech.upper())

        tags = pivot_attrs.get("shared_tags", [])
        if tags:
            label_parts.append(tags[0].upper().replace("-", "_")[:8])

        type_mix = pivot_attrs.get("ioc_type_mix", [])
        if type_mix:
            abbrev_map = {
                "ipv4-addr": "IP", "domain-name": "DOM", "url": "URL",
                "file:hashes.SHA-256": "HASH", "file:hashes.MD5": "HASH",
                "email-addr": "EMAIL",
            }
            abbrevs = list(dict.fromkeys(abbrev_map.get(t, "IOC") for t in type_mix))
            label_parts.append("+".join(abbrevs[:2]))

        # Short deterministic suffix derived from member fingerprints
        fps = "".join(sorted(ioc.fingerprint for ioc in cluster_iocs))
        suffix = hashlib.sha256(fps.encode()).hexdigest()[:4].upper()

        name = "-".join(filter(None, label_parts)) or "CLUSTER"
        return f"{name}-{suffix}"


# ---------------------------------------------------------------------------
# Convenience facade
# ---------------------------------------------------------------------------

def cluster_and_enrich(
    iocs: List[IOC],
    graph: Optional[ThreatGraph] = None,
    similarity_threshold: float = 0.35,
    min_cluster_size: int = 2,
) -> Tuple[List[Campaign], ThreatGraph]:
    """
    One-shot: cluster IOCs, merge campaign nodes into the graph, and return both.

    If no graph is provided, a new ThreatGraph is built from the IOC list.
    """
    engine = CampaignClusteringEngine(
        similarity_threshold=similarity_threshold,
        min_cluster_size=min_cluster_size,
    )

    if graph is None:
        builder = GraphBuilder()
        builder.add_iocs(iocs)
        graph = builder.build()

    campaigns = engine.cluster(iocs)
    engine.merge_into_graph(campaigns, graph)
    return campaigns, graph
