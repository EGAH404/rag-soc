# RAG SOC


## Services
- Qdrant : localhost:6333 (REST), localhost:6334 (gRPC)
- Ollama : localhost:11434

## Conventions de commit
feat / fix / docs / infra / refactor / test / chore


Markdown

## 📥 Étage 1 : Ingestion, Normalisation et Sécurisation

Ce module constitue le point d'entrée du pipeline RAG. Il transforme des sources hétérogènes (playbooks PDF, guides ANSSI/NIST, règles de détection Sigma) en objets normalisés, structurés en Markdown et anonymisés avant l'étape de *chunking* et d'indexation.

### Arborescence des composants

```text
src/
├── core/
│   └── schemas.py                  # Contrats de données Pydantic (RawDocuments, UserRole, DocumentType)
└── ingestion/
    ├── anonymizer.py               # Masquage des données personnelles (PII)
    └── parsers/
        ├── pdf_parser.py           # Parseur PDF -> Markdown (PyMuPDF4LLM)
        └── sigma_parser.py         # Parseur YAML sécurisé pour règles Sigma
```

### Installation des dépendances

Dans votre environnement virtuel actif (.venv) :
Bash

```python -m pip install pydantic pymupdf4llm pyyaml pytest```

### Ce qui a été implémenté

    Schémas normalisés (src/core/schemas.py) :

        Contrat d'interface unifié RawDocuments encapsulant doc_path, doc_type (DocumentType), doc_content (Markdown), metadata et les droits d'accès RBAC (allowed_roles via UserRole).

    Parseur PDF (src/ingestion/parsers/pdf_parser.py) :

        Extraction via pymupdf4llm conservant la hiérarchie Markdown (#, ##) et les tableaux (essentiel pour les playbooks et guides ANSSI/NIST).

    Parseur de règles Sigma (src/ingestion/parsers/sigma_parser.py) :

        Chargement sécurisé via yaml.safe_load, validation structurelle du bloc detection et calcul d'empreinte SHA-256 anti-empoisonnement.

        Extraction des champs clés (title, description, level, status, logsource, detection, falsepositives) et des tags MITRE ATT&CK (attack.*), reconditionnés en Markdown structuré.

    Module d'anonymisation PII (src/ingestion/anonymizer.py) :

        Détection et masquage des données personnelles/sensibles (IP privées, e-mails, identifiants) avant indexation tout en préservant les artefacts techniques utiles au SOC.

### Guide d'utilisation (pour l'équipe)
1. Parser un playbook PDF ou une règle Sigma

Les deux parseurs retournent un objet RawDocuments prêt pour la suite du pipeline :
```Python

from src.core.schemas import UserRole
from src.ingestion.parsers.pdf_parser import PDFParser
from src.ingestion.parsers.sigma_parser import SigmaParser

# Exemple 1 : Ingestion d'un PDF
pdf_parser = PDFParser()
raw_pdf = pdf_parser.parse_to_raw_document(
    "data/raw/guide_anssi.pdf",
    allowed_roles=[UserRole.ANALYSTE_N1],
)

# Exemple 2 : Ingestion d'une règle Sigma (.yml / .yaml)
sigma_parser = SigmaParser()
raw_sigma = sigma_parser.parse_to_raw_document(
    "data/raw/sigma_rules/proc_creation_powershell.yml",
    allowed_roles=[UserRole.ANALYSTE_N1],
)

print(raw_sigma.doc_content)  # Contenu formaté en Markdown
print(raw_sigma.metadata)     # Métadonnées (level, mitre_attack_tags, sha256, etc.)
```
2. Chaîner avec l'anonymiseur avant le chunking

Avant d'envoyer le RawDocuments au module de découpage (chunking), passez-le dans Anonymizer :
```Python

from src.ingestion.anonymizer import Anonymizer

anonymizer = Anonymizer()
cleaned_doc = anonymizer.process_document(raw_pdf)

# Attributs disponibles pour l'étage 2 (Chunking) :
# - cleaned_doc.doc_content   (str : texte Markdown nettoyé)
# - cleaned_doc.allowed_roles (list[UserRole] : à propager sur chaque chunk)
# - cleaned_doc.metadata      (dict : métadonnées à conserver dans le payload Qdrant)
```
### Lancer les tests unitaires

Pour vérifier que les parseurs fonctionnent correctement dans votre environnement :
Bash

```python -m pytest tests/unit/test_pdf_parser.py tests/unit/test_sigma_parser.py -v ```
