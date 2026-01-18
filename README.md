# Credential Harvester / Phishing Detector Tool

**Console-based phishing analysis utility**  
(SEN201) Assignment 

**Student Information**  
- **Name**: Odion Godsone  
- **Department**: Computer Science  
- **Matriculation Number**: 24/13845

## Names & Nomenclatures (design ↔ implementation match)

- Class: `PhishDetector`
- Attributes: `risk_score`, `report_lines`, `suspicious_keywords`, `suspicious_tlds`, `homoglyph_map`
- Important methods: `analyze_url()`, `analyze_html_content()`, `calculate_risk_score()`, `generate_report()`, `save_report()`
- Data file: `analysis_report.txt` (output)
- Main loop functions: `display_menu()`, `main()`

## How to run

```bash
python phish_detector.py
