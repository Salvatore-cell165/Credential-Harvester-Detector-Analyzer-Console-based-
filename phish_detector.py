import re
import os
from urllib.parse import urlparse

class PhishDetector:
    def __init__(self):
        self.risk_score = 0
        self.report_lines = []
        self.suspicious_keywords = [
            "login", "signin", "account", "verify", "update", "secure", "bank",
            "paypal", "microsoft", "office", "apple", "amazon", "password", "credential"
        ]
        self.suspicious_tlds = [".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".club"]
        self.homoglyph_map = self.load_homoglyph_map()

    def load_homoglyph_map(self):
        # Very simplified homoglyph substitution map (real-world would be much larger)
        return {
            'a': ['а', 'ɑ'],     # cyrillic a, greek alpha
            'o': ['о', 'ο'],     # cyrillic o, greek omicron
            'e': ['е', 'ė'],
            'i': ['і', '1'],
            'l': ['1', 'І'],
            '0': ['Ο', 'о']
        }

    def contains_homoglyph(self, text):
        for char, confusables in self.homoglyph_map.items():
            for conf in confusables:
                if conf in text:
                    return True, f"Homoglyph '{conf}' → '{char}'"
        return False, None

    def analyze_url(self, url):
        self.report_lines.append(f"URL: {url}")
        
        parsed = urlparse(url)
        domain = parsed.netloc.lower()
        path = parsed.path.lower()

        # Length check
        if len(url) > 75:
            self.risk_score += 15
            self.report_lines.append("→ Very long URL (+15)")

        # Suspicious TLD
        for tld in self.suspicious_tlds:
            if domain.endswith(tld):
                self.risk_score += 25
                self.report_lines.append(f"→ Suspicious TLD: {tld} (+25)")

        # Keywords in domain or path
        for kw in self.suspicious_keywords:
            if kw in domain or kw in path:
                self.risk_score += 12
                self.report_lines.append(f"→ Suspicious keyword '{kw}' in URL (+12)")

        # Homoglyph in domain
        has_homo, homo_info = self.contains_homoglyph(domain)
        if has_homo:
            self.risk_score += 30
            self.report_lines.append(f"→ Homoglyph detected in domain: {homo_info} (+30)")

    def analyze_html_content(self, content):
        self.report_lines.append("\nHTML Content Analysis:")

        # Very basic login form detection
        if re.search(r'<input[^>]*type=["\']?(password|text)[^>]*name=["\']?(pass|password|email|user|login)[^>]*>', content, re.IGNORECASE):
            self.risk_score += 35
            self.report_lines.append("→ Contains password / login input fields (+35)")

        # Action pointing to external / suspicious domain
        action_matches = re.findall(r'action=["\'](.*?)["\']', content, re.IGNORECASE)
        for action in action_matches:
            if "http" in action and not action.startswith("https://example.com"):  # simplistic
                self.risk_score += 20
                self.report_lines.append(f"→ Form action to: {action} (+20)")

        # Common phishing phrases
        phishing_phrases = ["verify your account", "update your payment", "your session has expired"]
        for phrase in phishing_phrases:
            if phrase.lower() in content.lower():
                self.risk_score += 15
                self.report_lines.append(f"→ Phishing phrase: '{phrase}' (+15)")

    def calculate_risk_score(self):
        # Cap at 100
        self.risk_score = min(self.risk_score, 100)
        return self.risk_score

    def generate_report(self):
        self.report_lines.insert(0, "═" * 60)
        self.report_lines.insert(1, "      PHISHING / CREDENTIAL HARVESTER ANALYZER REPORT")
        self.report_lines.insert(2, "═" * 60)
        self.report_lines.append(f"\nFinal Risk Score: {self.risk_score}/100")
        if self.risk_score >= 70:
            self.report_lines.append("VERDICT: HIGH RISK – Likely credential harvester / phishing")
        elif self.risk_score >= 40:
            self.report_lines.append("VERDICT: MEDIUM RISK – Suspicious elements detected")
        else:
            self.report_lines.append("VERDICT: LOW RISK – No strong phishing indicators found")

    def save_report(self, filename="analysis_report.txt"):
        with open(filename, "w", encoding="utf-8") as f:
            f.write("\n".join(self.report_lines))
        print(f"\nReport saved to: {os.path.abspath(filename)}")

    def run_analysis(self):
        print("\nWhat would you like to analyze?")
        print("1. URL")
        print("2. Local HTML file")
        choice = input("→ ").strip()

        detector = PhishDetector()  # fresh instance per analysis

        if choice == "1":
            url = input("Enter URL: ").strip()
            detector.analyze_url(url)
        elif choice == "2":
            filepath = input("Enter HTML file path: ").strip()
            if not os.path.exists(filepath):
                print("File not found.")
                return
            with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()
            detector.analyze_html_content(content)
        else:
            print("Invalid choice.")
            return

        detector.generate_report()
        detector.save_report()
        print("\n".join(detector.report_lines))

def display_menu():
    print("\n" + "═"*60)
    print("      Credential Harvester / Phishing Detector Tool")
    print("═"*60)
    print("1. Run analysis")
    print("2. Exit")
    print("═"*60)

def main():
    while True:
        display_menu()
        choice = input("Choose (1-2): ").strip()
        if choice == "1":
            PhishDetector().run_analysis()   # using class method style
        elif choice == "2":
            print("Exiting. Stay safe online.")
            break
        else:
            print("Invalid choice.")

if __name__ == "__main__":
    main()