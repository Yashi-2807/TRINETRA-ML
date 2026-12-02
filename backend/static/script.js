/* ================================================================

   TRINETRA-MI — COMPLETE FRONTEND CONTROLLER

   QR Analysis | Combined URL Analysis | SMS Analysis | Email Analysis

   ================================================================ */

"use strict";

document.addEventListener("DOMContentLoaded", () => {

    /* ============================================================

       1. COMMON HELPERS

       ============================================================ */

    const $ = (selector, root = document) => root.querySelector(selector);

    const $$ = (selector, root = document) =>

        Array.from(root.querySelectorAll(selector));

    const byId = (id) => document.getElementById(id);

    const escapeHTML = (value) => {

        return String(value ?? "").replace(/[&<>"']/g, (character) => {

            const entities = {

                "&": "&amp;",

                "<": "&lt;",

                ">": "&gt;",

                '"': "&quot;",

                "'": "&#39;"

            };

            return entities[character];

        });

    };

    const humanize = (value) => {

        if (value === null || value === undefined || value === "") {

            return "Not available";

        }

        return String(value)

            .replace(/\_/g, " ")

            .replace(/([a-z])([A-Z])/g, "$1 $2")

            .replace(/\s+/g, " ")

            .trim()

            .replace(/\b\w/g, (character) => character.toUpperCase());

    };

    const formatValue = (value) => {

        if (value === null || value === undefined || value === "") {

            return "Not available";

        }

        if (typeof value === "boolean") {

            return value ? "Yes" : "No";

        }

        if (typeof value === "number") {

            return Number.isInteger(value)

                ? String(value)

                : value.toFixed(2);

        }

        if (Array.isArray(value)) {

            return value.length

                ? value.map(formatValue).join(", ")

                : "None";

        }

        if (typeof value === "object") {

            return JSON.stringify(value, null, 2);

        }

        return String(value);

    };

    const getErrorMessage = (error, data) => {

        if (data && typeof data.detail === "string") {

            return data.detail;

        }

        if (data && typeof data.message === "string") {

            return data.message;

        }

        if (error && error.message) {

            return error.message;

        }

        return "Something went wrong. Please try again.";

    };

    const showMessage = (container, message, type = "info") => {

        if (!container) return;

        container.hidden = false;

        container.classList.remove(

            "message-success",

            "message-error",

            "message-warning",

            "message-info"

        );

        container.classList.add(`message-${type}`);

        container.textContent = message;

        container.setAttribute(

            "role",

            type === "error" ? "alert" : "status"

        );

    };

    const clearOutput = (container) => {

        if (!container) return;

        container.replaceChildren();

        container.hidden = false;

        container.removeAttribute("role");

    };

    const showLoading = (

        container,

        message = "Analyzing your input..."

    ) => {

        if (!container) return;

        clearOutput(container);

        const loading = document.createElement("div");

        loading.className = "analysis-loading";

        loading.setAttribute("role", "status");

        const spinner = document.createElement("span");

        spinner.className = "loading-spinner";

        spinner.setAttribute("aria-hidden", "true");

        const text = document.createElement("p");

        text.textContent = message;

        loading.append(spinner, text);

        container.appendChild(loading);

    };

    const setFormBusy = (

        form,

        busy,

        loadingLabel = "Analyzing..."

    ) => {

        if (!form) return;

        const button = $('button[type="submit"]', form);

        if (!button) return;

        if (busy) {

            button.dataset.originalText = button.textContent.trim();

            button.disabled = true;

            button.setAttribute("aria-busy", "true");

            button.textContent = loadingLabel;

        } else {

            button.disabled = false;

            button.removeAttribute("aria-busy");

            if (button.dataset.originalText) {

                button.textContent = button.dataset.originalText;

                delete button.dataset.originalText;

            }

        }

    };

    async function requestJSON(url, options = {}) {

        const response = await fetch(url, options);

        let data;

        try {

            data = await response.json();

        } catch {

            data = {};

        }

        if (!response.ok) {

            throw new Error(

                getErrorMessage(

                    new Error(

                        `Request failed with status ${response.status}`

                    ),

                    data

                )

            );

        }

        return data;

    }

    const postJSON = (url, body) => {

        return requestJSON(url, {

            method: "POST",

            headers: {

                "Content-Type": "application/json",

                "Accept": "application/json"

            },

            body: JSON.stringify(body)

        });

    };

    const postFile = (url, file) => {

        const formData = new FormData();

        formData.append("file", file);

        return requestJSON(url, {

            method: "POST",

            body: formData,

            headers: {

                "Accept": "application/json"

            }

        });

    };

    const firstAvailable = (...values) => {

        return values.find(

            (value) =>

                value !== undefined &&

                value !== null &&

                value !== ""

        );

    };

    const isObject = (value) => {

        return value !== null &&

            typeof value === "object" &&

            !Array.isArray(value);

    };

    /* ============================================================

       2. RISK AND RESPONSE NORMALIZATION

       ============================================================ */

    const getRiskScore = (data) => {

        // Only accept fields explicitly defined as risk scores.

        // A model's confidence/probability is not automatically a

        // risk score, so do not convert it into one.

        const candidates = [

            data?.risk_score,

            data?.qr_risk_score,

            data?.combined_risk_score,

            data?.final_risk_score,

            data?.threat_score,

            data?.analysis?.risk_score,

            data?.analysis?.qr_risk_score,

            data?.analysis?.combined_risk_score,

            data?.analysis?.final_risk_score,

            data?.redirection_analysis?.final_risk,

            data?.redirection_analysis?.risk_score,

            data?.qr_url_analysis?.analysis?.qr_risk_score,

            data?.url_analysis?.analysis?.risk_score

        ];

        for (const raw of candidates) {

            if (

                raw === null ||

                raw === undefined ||

                raw === ""

            ) {

                continue;

            }

            const score = Number(raw);

            if (

                Number.isFinite(score) &&

                score >= 0 &&

                score <= 100

            ) {

                return score;

            }

        }

        return null;

    };

    const normalizeRiskLevel = (value) => {

        const level = String(value ?? "").toLowerCase();

        if (

            level.includes("unassessed") ||

            level.includes("incomplete") ||

            level.includes("partial") ||

            level.includes("unknown") ||

            level.includes("not assessed")

        ) {

            return "UNASSESSED";

        }

        if (
            level.includes("review") ||
            level.includes("needs review") ||
            level.includes("suspicious")
        ) {
            return "MEDIUM";
        }

        if (

            level.includes("critical") ||

            level.includes("very high")

        ) {

            return "CRITICAL";

        }

        if (

            level.includes("high") ||

            level.includes("danger") ||

            level.includes("malicious") ||

            level.includes("unsafe") ||

            level.includes("phishing") ||

            level.includes("spam")

        ) {

            return "HIGH";

        }

        if (

            level.includes("medium") ||

            level.includes("moderate") ||

            level.includes("suspicious")

        ) {

            return "MEDIUM";

        }

        if (

            level.includes("low") ||

            level.includes("safe") ||

            level.includes("ham") ||

            level.includes("benign")

        ) {

            return "LOW";

        }

        return "UNKNOWN";

    };

    const getRiskLevel = (data) => {

        // Do not display a definite risk classification when the

        // redirection assessment is explicitly incomplete.

        const scanStatus = String(

            firstAvailable(

                data?.status,

                data?.assessment_status,

                data?.redirection_analysis?.status,

                data?.redirection_analysis?.assessment_status

            ) ?? ""

        ).toLowerCase();

        const redirectionVerdict = String(

            data?.redirection_analysis?.verdict ?? ""

        );

        if (

            data?.assessment_complete === false ||

            data?.redirection_analysis?.assessment_complete === false ||

            /incomplete|partial|could not be fully verified/.test(

                scanStatus

            ) ||

            /incomplete|partial|could not be fully verified/i.test(

                redirectionVerdict

            )

        ) {

            return "UNASSESSED";

        }

        const explicit = firstAvailable(

            data?.risk_level,

            data?.risk,

            data?.analysis?.risk_level,

            data?.analysis?.risk,

            data?.redirection_analysis?.risk_level,

            data?.qr_url_analysis?.analysis?.risk_level

        );

        if (explicit !== undefined) {

            return normalizeRiskLevel(explicit);

        }

        const prediction = String(

            firstAvailable(

                data?.prediction,

                data?.classification,

                data?.label,

                data?.analysis?.prediction,

                data?.analysis?.classification,

                data?.qr_url_analysis?.analysis?.prediction

            ) ?? ""

        ).toLowerCase();

        if (

            prediction.includes("unsafe") ||

            prediction.includes("phishing") ||

            prediction.includes("malicious") ||

            prediction.includes("spam")

        ) {

            return "HIGH";

        }

        if (

            prediction.includes("safe") ||

            prediction.includes("benign") ||

            prediction === "ham"

        ) {

            return "LOW";

        }

        const score = getRiskScore(data);

        if (score !== null) {

            if (score >= 80) return "CRITICAL";

            if (score >= 60) return "HIGH";

            if (score >= 35) return "MEDIUM";

            return "LOW";

        }

        return "UNKNOWN";

    };

    const getPrediction = (data) => {

        return firstAvailable(

            data?.prediction,

            data?.classification,

            data?.label,

            data?.result,

            data?.analysis?.prediction,

            data?.analysis?.classification,

            data?.analysis?.label,

            data?.qr_url_analysis?.analysis?.prediction,

            data?.redirection_analysis?.prediction

        );

    };

    const getReasons = (data) => {

        const candidates = [

            data?.indicators,

            data?.reasons,

            data?.rule_reasons,

            data?.warnings,

            data?.analysis?.indicators,

            data?.analysis?.reasons,

            data?.analysis?.rule_reasons,

            data?.qr_url_analysis?.analysis?.rule_reasons,

            data?.redirection_analysis?.indicators,

            data?.redirection_analysis?.reasons

        ];

        const reasons = candidates.find(

            (value) => Array.isArray(value) && value.length > 0

        );

        if (reasons) {

            return reasons.map((item) => {

                if (typeof item === "string") return item;

                if (isObject(item)) {

                    return firstAvailable(

                        item.message,

                        item.reason,

                        item.description,

                        item.name,

                        JSON.stringify(item)

                    );

                }

                return String(item);

            });

        }

        const singleReason = firstAvailable(

            data?.message,

            data?.analysis?.message

        );

        return singleReason ? [String(singleReason)] : [];

    };

    const getAnalysis = (data) => {

        if (!isObject(data)) return {};

        if (isObject(data.analysis)) return data.analysis;

        if (isObject(data.qr_url_analysis?.analysis)) {

            return data.qr_url_analysis.analysis;

        }

        if (isObject(data.url_analysis?.analysis)) {

            return data.url_analysis.analysis;

        }

        return data;

    };

    const getStatusLabel = (data) => {

        const level = getRiskLevel(data);

        const labels = {

            CRITICAL: "Critical Risk",

            HIGH: "High Risk",

            MEDIUM: "Moderate Risk",

            LOW: "Low Risk",

            UNASSESSED: "Not Assessed",

            UNKNOWN: "Assessment Inconclusive"

        };

        return labels[level] || "Assessment Inconclusive";

    };

    const getRiskExplanation = (level) => {

        const explanations = {

            CRITICAL:

                "The available analysis indicates a very high level of risk. Avoid opening the destination or sharing sensitive information.",

            HIGH:

                "The available analysis identified potentially dangerous characteristics. Do not enter passwords, OTPs, or payment details.",

            MEDIUM:

                "Some characteristics may require caution. Verify the source independently before interacting with the content.",

            LOW:

                "The available checks indicate a lower level of risk. This is not a guarantee that the content is safe.",

            UNASSESSED:

                "The content was received, but a risk classification was not available for this content type.",

            UNKNOWN:

                "The system did not provide enough information to assign a clear risk category."

        };

        return explanations[level] || explanations.UNKNOWN;

    };

    const collectSections = (data) => {
    const sections = [];

    if (!isObject(data)) return sections;

    const addSection = (title, value) => {
        if (
            value === null ||
            value === undefined ||
            value === ""
        ) {
            return;
        }

        sections.push({ title, value });
    };

    const addAnalysis = (title, value) => {
        if (!isObject(value)) {
            addSection(title, value);
            return;
        }

        Object.entries(value).forEach(([key, item]) => {
            if (
                item === null ||
                item === undefined ||
                item === ""
            ) {
                return;
            }

            addSection(`${title} — ${humanize(key)}`, item);
        });
    };

    // Main response information.
    Object.entries(data).forEach(([key, value]) => {
        if (
            [
                "analysis",
                "qr_url_analysis",
                "url_analysis",
                "redirection_analysis",
                "obfuscation_analysis",
                "model_info"
            ].includes(key)
        ) {
            return;
        }

        addSection(humanize(key), value);
    });

    // QR phishing model results.
    if (isObject(data.qr_url_analysis)) {
        addAnalysis(
            "QR URL Model",
            data.qr_url_analysis.analysis
        );
    }

    if (isObject(data.url_analysis)) {
        addAnalysis(
            "URL Analysis",
            data.url_analysis.analysis
        );
    }

    // Redirection chain results.
    if (isObject(data.redirection_analysis)) {
        addAnalysis(
            "Redirection Analysis",
            data.redirection_analysis
        );
    }

    // Direct analysis responses, including non-URL QR content.
    if (isObject(data.analysis)) {
        addAnalysis("Model Analysis", data.analysis);
    }

    // Other useful analysis sections.
    if (isObject(data.obfuscation_analysis)) {
        addAnalysis(
            "Obfuscation Analysis",
            data.obfuscation_analysis
        );
    }

    return sections;
};

    /* ============================================================

       3. RESULT RENDERING

       ============================================================ */

    const renderAnalysis = (container, response, title = "Analysis Results") => {
        if (!container) return;

        clearOutput(container);

        if (!isObject(response)) {
            showMessage(
                container,
                "The server returned an invalid analysis response.",
                "error"
            );
            return;
        }

        const data = isObject(response.result)
            ? { ...response.result, ...response }
            : response;

        const level = getRiskLevel(data);
        const score = getRiskScore(data);
        const prediction = getPrediction(data);
        const reasons = getReasons(data);

        const riskClass = ({
            CRITICAL: "high",
            HIGH: "high",
            MEDIUM: "medium",
            LOW: "low",
            UNASSESSED: "unknown",
            UNKNOWN: "unknown"
        })[level] || "unknown";

        const make = (tag, className, text) => {
            const el = document.createElement(tag);
            if (className) el.className = className;
            if (text !== undefined && text !== null) {
                el.textContent = String(text);
            }
            return el;
        };

        const report = make("section", "analysis-result");
        report.appendChild(make("h3", "analysis-title", title));

        // Three user-friendly result tabs.
        const tabs = make("div", "result-tabs");
        tabs.setAttribute("role", "tablist");

        const panels = make("div", "result-tab-panels");
        const summary = make("section", "result-panel");
        const meter = make("section", "result-panel");
        const details = make("section", "result-panel detailed-report");

        const panelList = [summary, meter, details];
        const names = ["Summary", "Risk Meter", "Detailed Report"];

        names.forEach((name, index) => {
            const button = make("button", "result-tab", name);
            button.type = "button";
            button.setAttribute("role", "tab");
            button.setAttribute("aria-selected", String(index === 0));
            button.addEventListener("click", () => {
                panelList.forEach((panel, i) => {
                    panel.hidden = i !== index;
                    tabs.children[i].setAttribute(
                        "aria-selected", String(i === index)
                    );
                });
         });
            tabs.appendChild(button);
        });

        panelList.forEach((panel, index) => {
            panel.hidden = index !== 0;
            panels.appendChild(panel);
        });

        // SUMMARY
        const header = make("div", `report-header ${riskClass}`);
        header.appendChild(make("span", "report-header-label", "ASSESSMENT RESULT"));
        header.appendChild(make("h3", "", getStatusLabel(data)));
        header.appendChild(make("p", "", getRiskExplanation(level)));
        summary.appendChild(header);

        if (prediction !== undefined && prediction !== null) {
            summary.appendChild(make("h4", "", "Prediction"));
            summary.appendChild(make("p", "", formatValue(prediction)));
        }

        if (reasons.length) {
            const reasonSection = make("section", "report-section");
            reasonSection.appendChild(make("h4", "", "Reasons and Indicators"));
            const list = document.createElement("ul");
            reasons.forEach(reason => list.appendChild(make("li", "", reason)));
            reasonSection.appendChild(list);
            summary.appendChild(reasonSection);
        }

        
        // RISK METER — use only scores supplied by the backend.
        const meterCard = make("section", `risk-meter-card ${riskClass}`);

        meterCard.appendChild(make("h3", "", "Risk Assessment"));
        meterCard.appendChild(
            make("p", "", "Threat score and supporting model indicators returned by the backend.")
        );

        const scoreValue = make(
            "div",
            "risk-meter-value",
            score === null ? "Score not provided" : `${score.toFixed(2)} / 100`
        );
        meterCard.appendChild(scoreValue);

        const track = make("div", "risk-meter-track");
        track.setAttribute("role", "progressbar");
        track.setAttribute("aria-label", "Risk score");
        track.setAttribute("aria-valuemin", "0");
        track.setAttribute("aria-valuemax", "100");

        const fill = make("div", `risk-meter-fill risk-${level.toLowerCase()}`);
        fill.style.width = score === null ? "0%" : `${score}%`;

        if (score !== null) {
            track.setAttribute("aria-valuenow", String(score));
        } else {
            track.setAttribute("aria-valuetext", "No numeric score provided");
        }

        track.appendChild(fill);
        meterCard.appendChild(track);

        const scale = make("div", "risk-meter-scale");
        ["0", "25", "50", "75", "100"].forEach(value => {
            scale.appendChild(make("span", "", value));
        });
        meterCard.appendChild(scale);

        meterCard.appendChild(
            make("p", "", `Risk category: ${getStatusLabel(data)}`)
        );

        meterCard.appendChild(
            make("p", "risk-explanation", getRiskExplanation(level))
        );

        // Read model scores from the actual QR backend response.
        // QR results may be nested inside qr_url_analysis.analysis.
        const analysisData = isObject(data.analysis)
            ? data.analysis
            : {};

        const sources = [
            data,
            analysisData,
            data.qr_url_analysis?.analysis,
            data.url_analysis?.analysis
        ].filter(isObject);

        const getMetric = (...keys) => {
            for (const source of sources) {
                for (const key of keys) {
                    const value = source[key];

                    if (
                        value !== null &&
                        value !== undefined &&
                        value !== "" &&
                        Number.isFinite(Number(value))
                    ) {
                        return Number(value);
                    }
                }
            }

            return null;
        };

        const modelMetrics = [
            {
                label: "Hybrid ML phishing score (/100)",
                value: getMetric(
                    "ml_phishing_score",
                    "hybrid_ml_score",
                    "hybrid_phishing_score"
                )
            },
            {
                label: "SVM phishing score (%)",
                value: getMetric(
                    "svm_phishing_probability",
                    "svm_phishing_score",
                    "svm_score"
                )
            },
            {
                label: "Random Forest phishing score (%)",
                value: getMetric(
                    "random_forest_phishing_probability",
                    "random_forest_phishing_score",
                    "rf_phishing_score",
                    "random_forest_score"
                )
            },
            {
                label: "Rule-based score (/100)",
                value: getMetric(
                    "rule_score",
                    "rule_based_score"
                )
            }
        ].filter(metric => metric.value !== null);

        if (modelMetrics.length > 0) {
            const breakdown = make(
                "section",
                "report-section model-score-breakdown"
            );

            breakdown.appendChild(
                make("h4", "", "Model Score Breakdown")
            );

            modelMetrics.forEach(metric => {
                const row = make("div", "report-data-row");

                row.appendChild(
                    make("strong", "", metric.label)
                );

                row.appendChild(
                    make(
                        "span",
                        "",
                        Number(metric.value.toFixed(2)).toString()
                    )
                );

                breakdown.appendChild(row);
            });

            meterCard.appendChild(breakdown);
        }

        // Explain the result using backend-provided indicators.
        if (reasons.length > 0) {
            const reasonSection = make("section", "report-section risk-reasons");
            reasonSection.appendChild(make("h4", "", "Why this result?"));

            const reasonList = document.createElement("ul");

            reasons.forEach(reason => {
                reasonList.appendChild(make("li", "", reason));
            });

            reasonSection.appendChild(reasonList);
            meterCard.appendChild(reasonSection);
        }

        meter.appendChild(meterCard);


        // DETAILED REPORT — include nested QR, URL and redirection results.
        const addDetail = (section, label, value) => {
            if (value === null || value === undefined || value === "") return;

            const row = make("div", "report-data-row");
            row.appendChild(make("strong", "", label));

            const valueCell = make("div", "");
            valueCell.style.overflowWrap = "anywhere";

            if (Array.isArray(value)) {
                const list = document.createElement("ul");
                value.forEach(item => list.appendChild(
                    make("li", "", formatValue(item))
                ));
                valueCell.appendChild(list);
            } else if (isObject(value)) {
                const pre = make("pre", "", formatValue(value));
                pre.style.whiteSpace = "pre-wrap";
                pre.style.overflowWrap = "anywhere";
                valueCell.appendChild(pre);
            } else {
                valueCell.textContent = formatValue(value);
            }

            row.appendChild(valueCell);
            section.appendChild(row);
        };

        const addObjectDetails = (section, object, prefix = "") => {
            if (!isObject(object)) {
                addDetail(section, prefix || "Result", object);
                return;
            }

            Object.entries(object).forEach(([key, value]) => {
                const label = prefix
                    ? `${prefix} — ${humanize(key)}`
                    : humanize(key);

                if (isObject(value)) {
                    addObjectDetails(section, value, label);
                } else {
                    addDetail(section, label, value);
                }
            });
        };

        details.appendChild(make("h3", "", "Detailed Analysis Report"));

        addDetail(details, "Module", data.module);
        addDetail(details, "Status", data.status);
        addDetail(details, "Content Type", data.content_type);
        addDetail(details, "Decoded Content", data.decoded_content);
        addDetail(details, "URL", data.url);

        if (data.analysis) {
            addObjectDetails(details, data.analysis, "Model Analysis");
        }

        if (data.qr_url_analysis) {
            addObjectDetails(details, data.qr_url_analysis, "QR URL Analysis");
        }

        if (data.url_analysis) {
            addObjectDetails(details, data.url_analysis, "URL Analysis");
        }

        if (data.redirection_analysis) {
            addObjectDetails(details, data.redirection_analysis, "Redirection Analysis");
        }

        if (data.obfuscation_analysis) {
            addObjectDetails(details, data.obfuscation_analysis, "Obfuscation Analysis");
        }

        addDetail(details, "Redirection Warning", data.redirection_error);
        addDetail(details, "Analysis Note", data.note);

        // Include other useful response fields without repeating nested reports.
        const excluded = new Set([
            "result", "analysis", "qr_url_analysis", "url_analysis",
            "redirection_analysis", "obfuscation_analysis",
            "module", "status", "content_type", "decoded_content",
            "url", "redirection_error", "note"
        ]);

        Object.entries(data).forEach(([key, value]) => {
            if (!excluded.has(key)) {
                addDetail(details, humanize(key), value);
            }
        });

        report.appendChild(tabs);
        report.appendChild(panels);
        container.appendChild(report);
        container.hidden = false;
        container.setAttribute("aria-live", "polite");
    };


    /*   ============================================================

       4. MOBILE NAVIGATION

       ============================================================ */

    const menuToggle = byId("menu-toggle");

    const navLinks = byId("nav-links");

    if (menuToggle && navLinks) {

        menuToggle.addEventListener("click", () => {

            const isOpen = navLinks.classList.toggle("active");

            menuToggle.setAttribute("aria-expanded", String(isOpen));

            menuToggle.setAttribute(

                "aria-label",

                isOpen ? "Close navigation menu" : "Open navigation menu"

            );

        });

        $$("a", navLinks).forEach((link) => {

            link.addEventListener("click", () => {

                navLinks.classList.remove("active");

                menuToggle.setAttribute("aria-expanded", "false");

            });

        });

    }

    /* ============================================================

       5. SMART INPUT DETECTION

       ============================================================ */

    const unifiedForm = byId("unified-form");

    const unifiedInput = byId("unified-input");

    const inputCounter = byId("input-counter");

    const inputTypeResult = byId("input-type-result");

    const detectedType = byId("detected-type");

    const detectedDescription = byId("detected-description");

    const continueAnalysis = byId("continue-analysis");

    let detectedInputType = null;

    let detectedInputValue = "";

    const looksLikeURL = (text) => {

        const value = text.trim();

        if (!value || /\s/.test(value)) return false;

        return /^(https?:\/\/|www\.)/i.test(value) ||

            /^[a-z0-9-]+(\.[a-z0-9-]+)+(?::\d+)?(?:[/?#].*)?$/i.test(value);

    };

    const looksLikeEmailAddress = (text) => {

        return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(text.trim());

    };

    const detectInputType = (text) => {

        const value = text.trim();

        if (!value) {

            return {

                type: null,

                title: "No content entered",

                description: "Enter content to identify its type."

            };

        }

        if (looksLikeURL(value)) {

            return {

                type: "url",

                title: "URL Detected",

                description:

                    "This input will use combined URL analysis, including available redirection and obfuscation checks."

            };

        }

        if (looksLikeEmailAddress(value)) {

            return {

                type: "email-address",

                title: "Email Address Detected",

                description:

                    "This appears to be an email address rather than the body of an email. Paste the message content for email analysis."

            };

        }

        const emailIndicators =

            /\b(from:|to:|subject:|dear\s|regards|sincerely|unsubscribe|sent from)\b/i;

        if (emailIndicators.test(value) && value.length > 80) {

            return {

                type: "email",

                title: "Email Content Detected",

                description:

                    "This resembles an email. It can be sent to the email analysis model."

            };

        }

        const smsIndicators =

            /\b(otp|won|winner|prize|claim|urgent|account blocked|verify your account|click here|bank|kyc|parcel|delivery|refund|lottery|limited time)\b/i;

        if (smsIndicators.test(value)) {

            return {

                type: "sms",

                title: "Possible SMS or Scam Message",

                description:

                    "This text contains message-like content. Review it with SMS analysis."

            };

        }

        return {

            type: "text",

            title: "General Text Detected",

            description:

                "This text does not clearly match a URL or email. Choose the most suitable analysis tool below."

        };

    };

    if (unifiedInput && inputCounter) {

        const updateCounter = () => {

            const maximum = unifiedInput.maxLength > 0

                ? unifiedInput.maxLength

                : 10000;

            inputCounter.textContent =

                `${unifiedInput.value.length} / ${maximum} characters`;

        };

        unifiedInput.addEventListener("input", updateCounter);

        updateCounter();

    }

    if (unifiedForm && unifiedInput) {

        unifiedForm.addEventListener("submit", (event) => {

            event.preventDefault();

            const value = unifiedInput.value.trim();

            if (!value) {

                if (inputTypeResult) {

                    inputTypeResult.hidden = false;

                    showMessage(

                        inputTypeResult,

                        "Please enter some content first.",

                        "warning"

                    );

                }

                return;

            }

            const result = detectInputType(value);

            detectedInputType = result.type;

            detectedInputValue = value;

            if (inputTypeResult) {

                inputTypeResult.hidden = false;

                inputTypeResult.classList.remove(

                    "message-success",

                    "message-error",

                    "message-warning",

                    "message-info"

                );

            }

            if (detectedType) {

                detectedType.textContent = result.title;

            }

            if (detectedDescription) {

                detectedDescription.textContent = result.description;

            }

            if (continueAnalysis) {

                continueAnalysis.hidden = !result.type ||

                    result.type === "email-address" ||

                    result.type === "text";

                continueAnalysis.disabled = continueAnalysis.hidden;

            }

            if (inputTypeResult) {

                inputTypeResult.classList.add("input-detection-result");

            }

        });

    }

    if (continueAnalysis) {

        continueAnalysis.addEventListener("click", async () => {

            if (!detectedInputType || !detectedInputValue) return;

            const value = detectedInputValue;

            // Route detected content into the matching existing module.
            if (detectedInputType === "url") {
                if (websiteURL) {
                    websiteURL.value = value;
                    urlForm?.requestSubmit();
                    urlForm?.scrollIntoView({ behavior: "smooth", block: "start" });
                    return;
                }

                showMessage(
                    inputTypeResult,
                    "The URL analysis form is not available on this page.",
                    "error"
                );
                return;
            }

            if (detectedInputType === "email") {
                if (emailContent && emailForm) {
                    emailContent.value = value;
                    emailForm.requestSubmit();
                    emailForm.scrollIntoView({ behavior: "smooth", block: "start" });
                    return;
                }

                showMessage(
                    inputTypeResult,
                    "The email analysis form is not available on this page.",
                    "error"
                );
                return;
            }

            if (detectedInputType === "sms") {
                // Prefer a dedicated SMS text form when the HTML includes one.
                if (smsContent && smsTextForm) {
                    smsContent.value = value;
                    smsTextForm.requestSubmit();
                    smsTextForm.scrollIntoView({ behavior: "smooth", block: "start" });
                    return;
                }

                // The current HTML may only contain SMS screenshot analysis.
                // In that case, analyze text directly and show the report in
                // the smart-input result area instead of silently doing nothing.
                if (inputTypeResult) {
                    showLoading(inputTypeResult, "Analyzing the message with the SMS model...");
                }

                continueAnalysis.disabled = true;

                try {
                    const data = await postJSON("/api/sms/analyze", { text: value });
                    renderAnalysis(
                        inputTypeResult,
                        data,
                        "SMS Analysis"
                    );
                } catch (error) {
                    showMessage(
                        inputTypeResult,
                        getErrorMessage(error),
                        "error"
                    );
                } finally {
                    continueAnalysis.disabled = false;
                }

                return;
            }

            if (detectedInputType === "email-address") {
                showMessage(
                    inputTypeResult,
                    "This looks like an email address, not an email message. Paste the email body, including its subject and message text, to analyze it.",
                    "warning"
                );
                return;
            }

            showMessage(
                inputTypeResult,
                "This content could not be confidently identified. Paste a URL, an email message, or a suspicious SMS, or use one of the dedicated analysis modules below.",
                "info"
            );
        });

    }

    /* ============================================================

       6. EMAIL ANALYSIS

       Endpoint: POST /api/email/analyze

       Request: { "email": "..." }

       ============================================================ */

    const emailForm = byId("email-form");

    const emailContent = byId("email-content");

    const emailResponse = byId("email-response");

    if (emailForm) {

        emailForm.addEventListener("submit", async (event) => {

            event.preventDefault();

            const text = emailContent?.value.trim();

            if (!text) {

                showMessage(

                    emailResponse,

                    "Please paste the email content you want to analyze.",

                    "warning"

                );

                return;

            }

            setFormBusy(emailForm, true, "Analyzing Email...");

            showLoading(

                emailResponse,

                "Analyzing email content..."

            );

            try {

                const data = await postJSON("/api/email/analyze", {

                    email: text

                });

                renderAnalysis(

                    emailResponse,

                    data,

                    "Email Analysis"

                );

            } catch (error) {

                showMessage(

                    emailResponse,

                    getErrorMessage(error),

                    "error"

                );

            } finally {

                setFormBusy(emailForm, false);

            }

        });

    }

    /* ============================================================

       7. SMS TEXT ANALYSIS

       Optional text input: #sms-content

       Endpoint: POST /api/sms/analyze

       Request: { "text": "..." }

       ============================================================ */

    const smsTextForm = byId("sms-text-form");

    const smsContent = byId("sms-content");

    const smsTextResponse = byId("sms-text-response");

    if (smsTextForm) {

        smsTextForm.addEventListener("submit", async (event) => {

            event.preventDefault();

            const text = smsContent?.value.trim();

            if (!text) {

                showMessage(

                    smsTextResponse,

                    "Please enter the SMS text you want to analyze.",

                    "warning"

                );

                return;

            }

            setFormBusy(smsTextForm, true, "Analyzing SMS...");

            showLoading(

                smsTextResponse,

                "Analyzing SMS text..."

            );

            try {

                const data = await postJSON("/api/sms/analyze", {

                    text

                });

                renderAnalysis(

                    smsTextResponse,

                    data,

                    "SMS Analysis"

                );

            } catch (error) {

                showMessage(

                    smsTextResponse,

                    getErrorMessage(error),

                    "error"

                );

            } finally {

                setFormBusy(smsTextForm, false);

            }

        });

    }

    /* ============================================================

       8. SMS SCREENSHOT / OCR ANALYSIS

       Endpoint: POST /api/sms/upload

       Multipart field: file

       ============================================================ */

    const smsForm = byId("sms-form");

    const smsImage = byId("sms-image");

    const smsResponse = byId("sms-response");

    if (smsForm) {

        smsForm.addEventListener("submit", async (event) => {

            event.preventDefault();

            const file = smsImage?.files?.[0];

            if (!file) {

                showMessage(

                    smsResponse,

                    "Please choose an SMS screenshot first.",

                    "warning"

                );

                return;

            }

            if (!file.type.startsWith("image/")) {

                showMessage(

                    smsResponse,

                    "Please upload a valid image file.",

                    "warning"

                );

                return;

            }

            setFormBusy(smsForm, true, "Extracting Text...");

            showLoading(

                smsResponse,

                "Extracting screenshot text and analyzing the message..."

            );

            try {

                const data = await postFile(

                    "/api/sms/upload",

                    file

                );

                renderAnalysis(

                    smsResponse,

                    data,

                    "SMS Screenshot Analysis"

                );

            } catch (error) {

                showMessage(

                    smsResponse,

                    getErrorMessage(error),

                    "error"

                );

            } finally {

                setFormBusy(smsForm, false);

            }

        });

    }

    /* ============================================================

       9. QR CODE ANALYSIS

       Endpoint: POST /api/qr/upload

       Multipart field: file

       The backend may return decoded content, QR URL analysis,

       redirection analysis, or non-URL QR content.

       ============================================================ */

    const qrForm = byId("qr-form");

    const qrImage = byId("qr-image");

    const qrResponse = byId("qr-response");

    if (qrForm) {

        qrForm.addEventListener("submit", async (event) => {

            event.preventDefault();

            const file = qrImage?.files?.[0];

            if (!file) {

                showMessage(

                    qrResponse,

                    "Please choose an image containing a QR code.",

                    "warning"

                );

                return;

            }

            if (!file.type.startsWith("image/")) {

                showMessage(

                    qrResponse,

                    "Please upload a valid QR-code image.",

                    "warning"

                );

                return;

            }

            setFormBusy(qrForm, true, "Analyzing QR...");

            showLoading(

                qrResponse,

                "Decoding the QR code and analyzing its content..."

            );

            try {

                const data = await postFile(

                    "/api/qr/upload",

                    file

                );

                const contentType = String(

                    data.content_type || ""

                ).toLowerCase();

                const moduleName = contentType === "url"

                    ? "QR Code and Destination Analysis"

                    : "QR Code Content Analysis";

                renderAnalysis(

                    qrResponse,

                    data,

                    moduleName

                );

            } catch (error) {

                showMessage(

                    qrResponse,

                    getErrorMessage(error),

                    "error"

                );

            } finally {

                setFormBusy(qrForm, false);

            }

        });

    }

    /* ============================================================

       10. COMBINED URL ANALYSIS

       Endpoint: POST /api/url/analyze

       Request: { "url": "https://..." }

       The backend is responsible for combining:

       - URL machine-learning analysis

       - Redirection analysis

       - URL obfuscation analysis, when implemented

       ============================================================ */

    const urlForm = byId("url-form");

    const websiteURL = byId("website-url");

    const urlResponse = byId("url-response");

    if (urlForm) {

        urlForm.addEventListener("submit", async (event) => {

            event.preventDefault();

            const url = websiteURL?.value.trim();

            if (!url) {

                showMessage(

                    urlResponse,

                    "Please enter a URL to analyze.",

                    "warning"

                );

                return;

            }

            if (/\s/.test(url)) {

                showMessage(

                    urlResponse,

                    "The URL contains spaces. Please check the input.",

                    "warning"

                );

                return;

            }

            setFormBusy(urlForm, true, "Analyzing URL...");

            showLoading(

                urlResponse,

                "Running URL analysis and checking available redirection information..."

            );

            try {

                const data = await postJSON(

                    "/api/url/analyze",

                    { url }

                );

                renderAnalysis(

                    urlResponse,

                    data,

                    "Combined URL Analysis"

                );

            } catch (error) {

                showMessage(

                    urlResponse,

                    getErrorMessage(error),

                    "error"

                );

            } finally {

                setFormBusy(urlForm, false);

            }

        });

    }

    /* ============================================================

       11. ACCESSIBILITY AND RESULT CONTAINER INITIALIZATION

       ============================================================ */

    [

        "email-response",

        "sms-response",

        "sms-text-response",

        "qr-response",

        "url-response"

    ].forEach((id) => {

        const container = byId(id);

        if (container) {

            container.setAttribute("aria-live", "polite");

            container.setAttribute("aria-atomic", "false");

        }

    });

    /*

     * There is intentionally no separate redirection-form handler.

     * Redirection analysis is requested through the QR and combined

     * URL endpoints, then displayed alongside their other findings.

     */

    console.info("TRINETRA-MI frontend initialized.");

});
