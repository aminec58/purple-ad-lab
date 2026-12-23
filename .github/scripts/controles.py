"""Contrôles du dépôt : règles Wazuh, règles Sigma, liens Markdown.

Usage, depuis la racine : python3 .github/scripts/controles.py
Dépendance : pySigma (pip install pysigma)
"""
import re
import sys
import urllib.parse
import xml.etree.ElementTree as ET
from pathlib import Path

from sigma.collection import SigmaCollection

erreurs = []


def erreur(fichier, message):
    erreurs.append(f"{fichier} : {message}")


def controler_xml():
    """XML bien formé, identifiants Wazuh uniques sur l'ensemble des fichiers."""
    vus = {}
    for f in sorted([*Path("detection").rglob("*.xml"), *Path("config").rglob("*.xml")]):
        texte = re.sub(r"^\s*<\?xml[^>]*\?>", "", f.read_text(encoding="utf-8-sig"))
        try:
            racine = ET.fromstring(f"<racine>{texte}</racine>")
        except ET.ParseError as e:
            erreur(f, e)
            continue
        if f.is_relative_to("detection"):
            for regle in racine.iter("rule"):
                rid = regle.get("id")
                if rid in vus:
                    erreur(f, f"règle {rid} déjà définie dans {vus[rid]}")
                vus[rid] = f
    print(f"Wazuh : {len(vus)} règles")
    return vus


def controler_catalogue(regles):
    """Chaque règle Wazuh figure dans detection/README.md, et inversement."""
    f = Path("detection/README.md")
    listees = set(re.findall(r"^\| `(\d{6})`", f.read_text(encoding="utf-8"), re.M))
    for rid in sorted(set(regles) ^ listees):
        erreur(f, f"règle {rid} présente d'un seul côté (catalogue ou fichiers XML)")


def controler_sigma():
    total = 0
    for f in sorted(Path("detection/sigma").glob("*.yml")):
        try:
            regles = SigmaCollection.load_ruleset([f])
            regles.resolve_rule_references()
            for regle in regles.rules:
                total += 1
                if hasattr(regle, "detection"):
                    for condition in regle.detection.parsed_condition:
                        condition.parsed
        except Exception as e:
            erreur(f, e)
    print(f"Sigma : {total} règles")


def ancre(titre):
    """Reproduit les ancres que GitHub donne aux titres."""
    titre = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", titre).strip().lower()
    return "".join(c for c in titre if c.isalnum() or c in " -_").replace(" ", "-")


def controler_liens():
    fichiers = sorted(p for p in Path(".").rglob("*.md") if ".git" not in p.parts)
    textes = {
        f.resolve(): re.sub(r"```.*?```", "", f.read_text(encoding="utf-8"), flags=re.S)
        for f in fichiers
    }
    ancres = {
        f: {ancre(t) for t in re.findall(r"^#+ (.+)$", texte, re.M)}
        for f, texte in textes.items()
    }
    total = 0
    for f in fichiers:
        for lien in re.findall(r"\]\(([^)\s]+)\)", textes[f.resolve()]):
            if lien.startswith(("http://", "https://", "mailto:")):
                continue
            total += 1
            chemin, _, fragment = urllib.parse.unquote(lien).partition("#")
            cible = (f.parent / chemin).resolve() if chemin else f.resolve()
            if not cible.exists():
                erreur(f, f"lien cassé : {lien}")
            elif fragment and cible in ancres and fragment not in ancres[cible]:
                erreur(f, f"titre introuvable : {lien}")
    print(f"Liens : {total} vérifiés")


controler_catalogue(controler_xml())
controler_sigma()
controler_liens()

for e in erreurs:
    print(f"ERREUR {e}")
sys.exit(1 if erreurs else 0)
