const fs = require('fs');
const path = require("path");
const pdf = require('pdf-parse');
const xlsx = require('xlsx');
const readline = require('readline');

// Create readline interface for user input
const rl = readline.createInterface({
  input: process.stdin,
  output: process.stdout
});

class FirewallRuleParser {
  constructor() {
    this.rules = [];
    this.currentRuleText = '';
    this.startPage = 0;
    this.endPage = 0;
  }

  // Get user input for page range
  async getUserInput() {
    return new Promise((resolve) => {
      rl.question('Enter start page number: ', (startPage) => {
        rl.question('Enter end page number: ', (endPage) => {
          this.startPage = parseInt(startPage) - 1; // Convert to 0-based index
          this.endPage = parseInt(endPage) - 1;
          rl.close();
          resolve();
        });
      });
    });
  }

  // Custom page renderer to collect text from specified pages
  render_page(pageData) {
    let render_options = {
      normalizeWhitespace: false,
      disableCombineTextItems: false
    }

    return pageData.getTextContent(render_options)
      .then((textContent) => {
        const pageIndex = pageData.pageIndex;

        // Only process pages within the specified range
        if (pageIndex >= this.startPage && pageIndex <= this.endPage) {
          console.log(`Processing page ${pageIndex + 1}...`);

          // Extract text items and join them
          const textItems = textContent.items.map(item => item.str);
          const pageText = textItems.join('\n');

          this.currentRuleText += pageText + '\n';
        }
      });
  }

  // Parse individual rule from text block
  parseRule(ruleText) {
    const rule = {
      ruleName: '',
      sourceNetworks: '',
      destinationNetworks: '',
      sourceZones: '',
      destinationZones: '',
      sourcePorts: '',
      destinationPorts: '',
      timeRange: '',
      action: ''
    };

    // Extract rule name (first line with number and colon)
    const ruleNameMatch = ruleText.match(/^(\d+):(.+?)$/m);
    if (ruleNameMatch) {
      rule.ruleName = `${ruleNameMatch[1]}:${ruleNameMatch[2].trim()}`;
    }

    // Extract Action
    const actionMatch = ruleText.match(/Action\s+(.+?)$/m);
    if (actionMatch) {
      rule.action = actionMatch[1].trim();
    }

    // Extract Source Zones
    const sourceZonesMatch = ruleText.match(/Source Zones\s+([\s\S]*?)(?=Destination Zones|Source Tunnels)/);
    if (sourceZonesMatch) {
      rule.sourceZones = this.cleanMultiLineField(sourceZonesMatch[1]);
    }

    // Extract Destination Zones
    const destZonesMatch = ruleText.match(/Destination Zones\s+([\s\S]*?)(?=Source Tunnels|Source Networks)/);
    if (destZonesMatch) {
      rule.destinationZones = this.cleanMultiLineField(destZonesMatch[1]);
    }

    // Extract Source Networks
    const sourceNetworksMatch = ruleText.match(/Source Networks\s+([\s\S]*?)(?=Original Client Networks|Destination Networks)/);
    if (sourceNetworksMatch) {
      rule.sourceNetworks = this.cleanMultiLineField(sourceNetworksMatch[1]);
    }

    // Extract Destination Networks
    const destNetworksMatch = ruleText.match(/Destination Networks\s+([\s\S]*?)(?=Safe Search|Youtube EDU|VLAN Tags)/);
    if (destNetworksMatch) {
      rule.destinationNetworks = this.cleanMultiLineField(destNetworksMatch[1]);
    }

    // Extract Source Ports
    const sourcePortsMatch = ruleText.match(/Source Ports\s+([\s\S]*?)(?=Destination Ports|Source ISE Metadata)/);
    if (sourcePortsMatch) {
      rule.sourcePorts = this.cleanMultiLineField(sourcePortsMatch[1]);
    }

    // Extract Destination Ports
    const destPortsMatch = ruleText.match(/Destination Ports\s+([\s\S]*?)(?=Source ISE Metadata|Security Group Tag)/);
    if (destPortsMatch) {
      rule.destinationPorts = this.cleanMultiLineField(destPortsMatch[1]);
    }

    // Extract Time Range
    const timeRangeMatch = ruleText.match(/Time Range\s+([\s\S]*?)(?=URLs|Intrusion Policy)/);
    if (timeRangeMatch) {
      rule.timeRange = this.cleanMultiLineField(timeRangeMatch[1]);
    }

    return rule;
  }

  // Clean multi-line field values
  cleanMultiLineField(text) {
    if (!text) return '';

    return text
      .split('\n')
      .map(line => line.trim())
      .filter(line => line.length > 0)
      .join(', ')
      .replace(/,\s*,/g, ',') // Remove double commas
      .trim();
  }

  // Split text into individual rules
  splitIntoRules(text) {
    // Split by rule pattern (number followed by colon followed by alphabets)
    const ruleSections = text.split(/(?=^\d+:[A-Za-z])/m);

    return ruleSections
      .filter(section => section.trim().length > 0)
      .filter(section => /^\d+:[A-Za-z]/.test(section.trim()));
  }

  // Comprehensive cleanup function to remove ONLY standalone page numbers from text
  cleanupPageNumbers(text) {
    console.log('Cleaning up standalone page numbers from text...');

    let cleanedText = text;

    // 1. Remove ONLY standalone page numbers on their own lines (1-999)
    cleanedText = cleanedText.replace(/^\s*\d{1,3}\s*$/gm, '');

    // 2. Remove page numbers that appear at the end of content lines, but preserve rule numbers
    // This regex looks for: content + whitespace + standalone digits + end of line
    // But NOT when the content ends with a colon (to preserve rule patterns like "10:")
    cleanedText = cleanedText.replace(/^(.+[^:\d])\s+\d{1,3}\s*$/gm, '$1');

    // 3. Remove page numbers in comma-separated lists (like "ICMP (1), 99")
    // Only remove if it's a trailing number after comma
    cleanedText = cleanedText.replace(/,\s*\d{1,3}(?=\s*$|,|\n)/g, '');

    // 4. Clean up any resulting multiple spaces or empty lines
    cleanedText = cleanedText.replace(/\s{2,}/g, ' ');
    cleanedText = cleanedText.replace(/^\s*$/gm, '');
    cleanedText = cleanedText.replace(/\n{3,}/g, '\n\n');

    // 5. Final cleanup: remove orphaned standalone digits that are clearly page numbers
    const lines = cleanedText.split('\n');
    const cleanedLines = lines.filter((line, index) => {
      const trimmedLine = line.trim();

      // Skip empty lines
      if (!trimmedLine) return true;

      // If line is just 1-3 digits, it's likely a page number - remove it
      if (/^\d{1,3}$/.test(trimmedLine)) {
        return false;
      }

      return true;
    });

    cleanedText = cleanedLines.join('\n');

    console.log('Standalone page number cleanup completed.');
    return cleanedText;
  }

  // Parse all rules from collected text
  parseRules() {
    console.log('Parsing rules from collected text...');

    // First, clean up page numbers from the entire text
    this.currentRuleText = this.cleanupPageNumbers(this.currentRuleText);

    const ruleSections = this.splitIntoRules(this.currentRuleText);
    console.log(`Found ${ruleSections.length} rule sections`);

    for (let i = 0; i < ruleSections.length; i++) {
      const ruleText = ruleSections[i];
      const parsedRule = this.parseRule(ruleText);

      // Only add rules that have a name
      if (parsedRule.ruleName) {
        this.rules.push(parsedRule);
        console.log(`Parsed rule: ${parsedRule.ruleName}`);
      }
    }

    console.log(`Total rules parsed: ${this.rules.length}`);
  }

  // Save rules as JSON
  saveAsJSON(filename = 'firewall_rules.json') {
    const jsonData = JSON.stringify(this.rules, null, 2);
    fs.writeFileSync(filename, jsonData);
    console.log(`JSON file saved as: ${filename}`);
  }

  // Save rules as Excel
  saveAsExcel(filename = 'firewall_rules.xlsx') {
    // Create workbook and worksheet
    const workbook = xlsx.utils.book_new();

    // Convert rules to array format for Excel
    const worksheetData = [
      [
        'Rule Name',
        'Source Networks',
        'Destination Networks',
        'Source Zones',
        'Destination Zones',
        'Source Ports',
        'Destination Ports',
        'Time Range',
        'Action'
      ]
    ];

    // Add rule data
    this.rules.forEach(rule => {
      worksheetData.push([
        rule.ruleName,
        rule.sourceNetworks,
        rule.destinationNetworks,
        rule.sourceZones,
        rule.destinationZones,
        rule.sourcePorts,
        rule.destinationPorts,
        rule.timeRange,
        rule.action
      ]);
    });

    // Create worksheet
    const worksheet = xlsx.utils.aoa_to_sheet(worksheetData);

    // Auto-size columns
    const colWidths = [];
    worksheetData[0].forEach((header, index) => {
      let maxWidth = header.length;
      worksheetData.forEach(row => {
        if (row[index] && row[index].length > maxWidth) {
          maxWidth = Math.min(row[index].length, 50); // Cap at 50 characters
        }
      });
      colWidths.push({ width: Math.max(maxWidth, 10) });
    });
    worksheet['!cols'] = colWidths;

    // Add worksheet to workbook
    xlsx.utils.book_append_sheet(workbook, worksheet, 'Firewall Rules');

    // Save the file
    xlsx.writeFile(workbook, filename);
    console.log(`Excel file saved as: ${filename}`);
  }

  // Main parsing function
  async parsePDF(pdfPath) {
    try {
      console.log('Reading PDF file...');
      const dataBuffer = fs.readFileSync(pdfPath);

      // Get user input for page range
      await this.getUserInput();

      const options = {
        pagerender: (pageData) => this.render_page(pageData)
      };

      // Parse PDF
      console.log(`Processing pages ${this.startPage + 1} to ${this.endPage + 1}...`);
      await pdf(dataBuffer, options);

      // Parse the collected text into rules
      this.parseRules();

      // Save outputs
      this.saveAsJSON();
      this.saveAsExcel();

      // Display summary
      console.log('\n=== PARSING SUMMARY ===');
      console.log(`Pages processed: ${this.startPage + 1} to ${this.endPage + 1}`);
      console.log(`Total rules extracted: ${this.rules.length}`);
      console.log('Files generated:');
      console.log('- firewall_rules.json');
      console.log('- firewall_rules.xlsx');

      // Display first few rules for verification
      if (this.rules.length > 0) {
        console.log('\n=== SAMPLE RULES ===');
        this.rules.slice(0, 3).forEach((rule, index) => {
          console.log(`\n${index + 1}. ${rule.ruleName}`);
          console.log(`   Action: ${rule.action}`);
          console.log(`   Source Zones: ${rule.sourceZones}`);
          console.log(`   Destination Zones: ${rule.destinationZones}`);
          console.log(`   Source Networks: ${rule.sourceNetworks.substring(0, 100)}${rule.sourceNetworks.length > 100 ? '...' : ''}`);
          console.log(`   Destination Networks: ${rule.destinationNetworks.substring(0, 100)}${rule.destinationNetworks.length > 100 ? '...' : ''}`);
        });
      }

    } catch (error) {
      console.error('Error parsing PDF:', error);
      throw error;
    }
  }
}

// Usage
async function main() {
  const parser = new FirewallRuleParser();

  // Check if PDF file exists
  const pdfPath = path.join(__dirname, "dump.pdf");
  if (!fs.existsSync(pdfPath)) {
    console.error('Error: dump.pdf not found in the current directory');
    return;
  }

  try {
    await parser.parsePDF(pdfPath);
  } catch (error) {
    console.error('Failed to parse PDF:', error.message);
    process.exit(1);
  }
}

// Run the script
if (require.main === module) {
  main();
}

module.exports = FirewallRuleParser;