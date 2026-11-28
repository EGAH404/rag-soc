"""
Module de parsing pour les règles de détection Sigma (YAML).
Formate la règle sous forme de Markdown structuré pour l'indexation RAG.
"""

import hashlib
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml

from src.core.schemas import DocumentType, RawDocuments, UserRole


class SigmaParser:
    """Parseur de règles de détection Sigma (format YAML)."""

    VALID_EXTENSIONS = {".yml", ".yaml"}

    def parse_to_raw_document(
        self,
        yaml_path: str | Path,
        allowed_roles: Optional[List[UserRole]] = None,
        custom_metadata: Optional[Dict[str, Any]] = None,
    ) -> RawDocuments:
        """Lit une règle Sigma YAML et la transforme en objet RawDocuments.

        Args:
            yaml_path: Chemin vers le fichier YAML Sigma.
            allowed_roles: Liste des rôles RBAC autorisés (par défaut Analyste N1).
            custom_metadata: Métadonnées additionnelles à fusionner.

        Returns:
            Instance de RawDocuments contenant la règle formatée en Markdown.

        Raises:
            FileNotFoundError: Si le fichier n'existe pas.
            ValueError: Si l'extension, la syntaxe YAML ou la structure Sigma est invalide.
        """
        path = Path(yaml_path)

        if not path.is_file():
            raise FileNotFoundError(f"Fichier YAML introuvable : {path}")

        if path.suffix.lower() not in self.VALID_EXTENSIONS:
            raise ValueError(f"Extension non valide pour une règle Sigma : {path.name}")

        # 1. Lecture brute et calcul d'empreinte (traçabilité / anti-empoisonnement)
        raw_bytes = path.read_bytes()
        file_hash = hashlib.sha256(raw_bytes).hexdigest()

        try:
            data = yaml.safe_load(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, yaml.YAMLError) as exc:
            raise ValueError(f"Erreur de lecture ou de syntaxe YAML dans {path.name} : {exc}") from exc

        # 2. Validation structurelle minimale d'une règle Sigma
        if not isinstance(data, dict) or "detection" not in data:
            raise ValueError(f"Le fichier {path.name} n'est pas une règle Sigma valide (bloc 'detection' manquant).")

        # 3. Extraction sécurisée des champs clés
        title = str(data.get("title") or "Règle Sigma sans titre")
        description = str(data.get("description") or "Aucune description fournie.")
        level = str(data.get("level") or "inconnu").lower()
        status = str(data.get("status") or "experimental").lower()

        logsource = data.get("logsource") if isinstance(data.get("logsource"), dict) else {}
        detection = data.get("detection") if isinstance(data.get("detection"), dict) else {}
        raw_tags = data.get("tags") if isinstance(data.get("tags"), list) else []
        false_positives = data.get("falsepositives") if isinstance(data.get("falsepositives"), list) else []
        references = data.get("references") if isinstance(data.get("references"), list) else []

        # Séparation des tags MITRE ATT&CK et des autres tags (ex: CVE)
        mitre_tags = [str(tag) for tag in raw_tags if isinstance(tag, str) and tag.startswith("attack.")]
        other_tags = [str(tag) for tag in raw_tags if isinstance(tag, str) and not tag.startswith("attack.")]

        # 4. Génération du Markdown optimisé pour le chunking et le LLM
        formatted_content = self._build_markdown_representation(
            title=title,
            description=description,
            level=level,
            status=status,
            logsource=logsource,
            detection=detection,
            mitre_tags=mitre_tags,
            other_tags=other_tags,
            false_positives=false_positives,
            references=references,
        )

        roles = allowed_roles if allowed_roles is not None else [UserRole.ANALYSTE_N1]

        metadata: Dict[str, Any] = {
            "file_name": path.name,
            "sha256": file_hash,
            "title": title,
            "level": level,
            "status": status,
            "mitre_attack_tags": mitre_tags,
            "rule_id": str(data.get("id", "")),
            "author": str(data.get("author", "")),
            "parser": "sigma_yaml_parser",
            **(custom_metadata or {}),
        }

        doc_type = getattr(DocumentType, "YAML", DocumentType.MARKDOWN)

        return RawDocuments(
            doc_path=str(path),
            doc_type=doc_type,
            doc_content=formatted_content,
            allowed_roles=roles,
            metadata=metadata,
        )

    def _build_markdown_representation(
        self,
        title: str,
        description: str,
        level: str,
        status: str,
        logsource: Dict[str, Any],
        detection: Dict[str, Any],
        mitre_tags: List[str],
        other_tags: List[str],
        false_positives: List[str],
        references: List[str],
    ) -> str:
        """Génère un rendu Markdown structuré et lisible par le LLM."""
        lines = [
            f"# Règle Sigma : {title}",
            "",
            f"**Description :** {description}",
            f"**Niveau de sévérité :** {level.upper()}",
            f"**Statut :** {status}",
        ]

        if logsource:
            lines.extend(["", "## Source de Logs (Logsource)"])
            for key, value in logsource.items():
                lines.append(f"- **{key}** : {value}")

        if mitre_tags:
            lines.extend(["", "## Techniques MITRE ATT&CK"])
            for tag in mitre_tags:
                lines.append(f"- `{tag}`")

        if other_tags:
            lines.extend(["", "## Autres Tags"])
            for tag in other_tags:
                lines.append(f"- `{tag}`")

        lines.extend([
            "",
            "## Logique de Détection (Detection)",
            "```yaml",
            yaml.dump(detection, default_flow_style=False, sort_keys=False, allow_unicode=True).strip(),
            "```",
        ])

        if false_positives:
            lines.extend(["", "## Faux Positifs Connus"])
            for fp in false_positives:
                lines.append(f"- {fp}")

        if references:
            lines.extend(["", "## Références"])
            for ref in references:
                lines.append(f"- {ref}")

        return "\n".join(lines)