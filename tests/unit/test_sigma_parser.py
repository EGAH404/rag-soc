from pathlib import Path
import textwrap
import pytest

from src.core.schemas import UserRole
from src.ingestion.parsers.sigma_parser import SigmaParser


@pytest.fixture
def parser() -> SigmaParser:
    """Instancie le parseur Sigma."""
    return SigmaParser()


@pytest.fixture
def sample_sigma_rule(tmp_path: Path) -> Path:
    """Crée une règle Sigma YAML complète et valide pour les tests."""
    rule_path = tmp_path / "proc_creation_powershell_encoded.yml"
    content = textwrap.dedent("""
    title: Execution de PowerShell Encodé
    id: 5f1b2c3d-4e5f-6a7b-8c9d-0e1f2a3b4c5d
    status: test
    description: Détecte la création de processus PowerShell exécutant des commandes encodées en Base64.
    author: Équipe SOC
    level: high
    logsource:
        category: process_creation
        product: windows
    detection:
        selection:
            Image|endswith: '\\powershell.exe'
            CommandLine|contains:
                - '-EncodedCommand'
                - '-e '
        condition: selection
    falsepositives:
        - Scripts d'administration légitimes
    references:
        - https://attack.mitre.org/techniques/T1059/001/
    tags:
        - attack.execution
        - attack.t1059.001
        - cve.2024.1234
    """)
    rule_path.write_text(content.strip(), encoding="utf-8")
    return rule_path


def test_sigma_parser_file_not_found(parser: SigmaParser):
    with pytest.raises(FileNotFoundError, match="introuvable"):
        parser.parse_to_raw_document("path/inexistant/rule.yml")


def test_sigma_parser_invalid_extension(parser: SigmaParser, tmp_path: Path):
    fake_file = tmp_path / "rule.txt"
    fake_file.write_text("not a yaml", encoding="utf-8")

    with pytest.raises(ValueError, match="Extension non valide"):
        parser.parse_to_raw_document(fake_file)


def test_sigma_parser_corrupted_yaml(parser: SigmaParser, tmp_path: Path):
    bad_yaml = tmp_path / "corrupted.yml"
    bad_yaml.write_text("title: test\ndetection: [unclosed_bracket", encoding="utf-8")

    with pytest.raises(ValueError, match="syntaxe YAML"):
        parser.parse_to_raw_document(bad_yaml)


def test_sigma_parser_non_sigma_yaml(parser: SigmaParser, tmp_path: Path):
    """Vérifie qu'un YAML valide mais sans bloc 'detection' est rejeté."""
    docker_compose = tmp_path / "docker-compose.yml"
    docker_compose.write_text("version: '3.8'\nservices:\n  qdrant:\n    image: qdrant/qdrant", encoding="utf-8")

    with pytest.raises(ValueError, match="bloc 'detection' manquant"):
        parser.parse_to_raw_document(docker_compose)


def test_sigma_parser_extraction_nominal(parser: SigmaParser, sample_sigma_rule: Path):
    raw_doc = parser.parse_to_raw_document(sample_sigma_rule)

    # Vérification du chemin et du contenu Markdown
    assert raw_doc.doc_path == str(sample_sigma_rule)
    assert "# Règle Sigma : Execution de PowerShell Encodé" in raw_doc.doc_content
    assert "**Niveau de sévérité :** HIGH" in raw_doc.doc_content
    assert "powershell.exe" in raw_doc.doc_content
    assert "Scripts d'administration légitimes" in raw_doc.doc_content
    assert "`cve.2024.1234`" in raw_doc.doc_content

    # Vérification des métadonnées et du RBAC par défaut
    assert raw_doc.metadata["level"] == "high"
    assert raw_doc.metadata["mitre_attack_tags"] == ["attack.execution", "attack.t1059.001"]
    assert len(raw_doc.metadata["sha256"]) == 64
    assert raw_doc.allowed_roles == [UserRole.ANALYSTE_N1]


def test_sigma_parser_custom_rbac_and_metadata(parser: SigmaParser, sample_sigma_rule: Path):
    """Vérifie la surcharge des rôles RBAC et des métadonnées."""
    raw_doc = parser.parse_to_raw_document(
        sample_sigma_rule,
        allowed_roles=[UserRole.ANALYSTE_N3],
        custom_metadata={"source_trust_score": 0.95},
    )

    assert raw_doc.allowed_roles == [UserRole.ANALYSTE_N3]
    assert raw_doc.metadata["source_trust_score"] == 0.95