# Firewall Rules PDF Parser

Extract firewall rules from PDF dumps and export to JSON/Excel format.

## Quick Start

1. **Install dependencies:**
   ```bash
   npm install
   ```

2. **Place your PDF file** named `dump.pdf` in the project directory

3. **Run the script:**
   ```bash
   npm start
   ```

4. **Enter page range** when prompted:
   - Start page: `1`
   - End page: `15`

## Output Files

- `firewall_rules.json` - Structured JSON data
- `firewall_rules.xlsx` - Excel spreadsheet

## Extracted Fields

- Rule Name
- Source/Destination Networks
- Source/Destination Zones  
- Source/Destination Ports
- Time Range
- Action

## Requirements

- Node.js
- PDF file named `dump.pdf`