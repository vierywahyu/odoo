/** @odoo-module **/
/**
 * Relay Ember glass: the pieces every board shares.
 *
 * * `headlineParts(text)`: one translated sentence with figures wrapped as {<sigil><figure>}; sigil + good,
 *   ~ warn, ! bad, = neutral (server: mn.mcp.home._fig). Returns [{text, tone|null}].
 * * <McpHeadline text=.../>, <McpRail readings=[{key,label,value,tone}]/>, <McpLedger rows cols bar/>.
 */
import { Component, useProps } from "@odoo/owl";

const SIGILS = { "+": "good", "~": "warn", "!": "bad", "=": "neutral", "*": "ember" };

export function headlineParts(text) {
    const parts = [];
    const re = /\{([+~!*=]?)([^}]*)\}/g;
    let last = 0;
    let match;
    const source = text || "";
    while ((match = re.exec(source))) {
        if (match.index > last) {
            parts.push({ text: source.slice(last, match.index), tone: null });
        }
        parts.push({ text: match[2], tone: SIGILS[match[1]] || "neutral" });
        last = re.lastIndex;
    }
    if (last < source.length) {
        parts.push({ text: source.slice(last), tone: null });
    }
    return parts;
}

export class McpHeadline extends Component {
    static template = "mn_mcp_server.Headline";
    props = useProps();

    get parts() {
        return headlineParts(this.props.text);
    }
}

export class McpRail extends Component {
    static template = "mn_mcp_server.Rail";
    props = useProps();
}

export class McpLedger extends Component {
    static template = "mn_mcp_server.Ledger";
    props = useProps();

    cell(row, col) {
        const value = row[col.key];
        if (col.num && typeof value === "number") {
            return value.toLocaleString();
        }
        return value === undefined || value === null || value === false ? "" : value;
    }

    onRow(row) {
        if (this.props.onRow) {
            this.props.onRow(row);
        }
    }
}
