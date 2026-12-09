import streamlit as st
from scan import run_scan


# =======================================================================
# Helper functions
# =======================================================================
def del_underscore(string):
    """Remove underscores from a string and capitalize words."""
    return string.replace("_", " ").title()


# =======================================================================
# Dashboard
# =======================================================================
st.set_page_config(page_title="HNDL Scanner", layout="wide")
st.title("Harvest Now, Decrypt Later Scanner")
st.caption("Assess TLS configuration and cryptographic risks for endpoints you are authorized to scan.")

# Input form in sidebar
with st.sidebar:
    st.header("New scan")
    with st.form("scan_form", enter_to_submit=False):
        hostname = st.text_input("Hostname or IP address", placeholder="example.com")
        port = st.number_input("Port", min_value=1, max_value=65535, value=443, step=1)
        secrecy_years = st.number_input("Required secrecy (years)", min_value=0, value=10, step=1)
        submitted = st.form_submit_button("Run scan", type="primary", use_container_width=True)

# Handle form submission
if submitted:
    hostname = hostname.strip()
    if not hostname:
        st.sidebar.error("Enter a hostname or IP address.")
    else:
        # Loading state while scan is running
        with st.spinner(f"Scanning {hostname}:{port}..."):
            st.session_state["scan_result"] = run_scan(hostname, int(port), int(secrecy_years))
            st.session_state["scan_secrecy_years"] = int(secrecy_years)

result = st.session_state.get("scan_result")

# No result
if not result:
    st.info("Enter a target in the sidebar and select **Run scan** to view the dashboard.")
    st.stop()

# Yes result --> Display
st.subheader(f"Results for {result['host']}:{result['port']}")
st.caption(
    f"Required secrecy period: "
    f"{st.session_state.get('scan_secrecy_years', 'unknown')} years"
)

# Show risk scores
risk_scores = result.get("risk_scores") or {}
score_cols = st.columns(4)
for column, category in zip(score_cols, ("key_exchange", "cipher", "certificate", "protocol")):
    cat_result = risk_scores.get(category) or {}
    score = cat_result.get("score")
    value = "Unassessed" if (score is None) else str(score)
    column.metric(del_underscore(category), value)
    if cat_result.get("status") == "unassessed":
        column.caption("Insufficient evidence to score")

# Make 6 tabs
NAMES = ["Overview", "Findings", "TLS & Ciphers", "Certificate", "Recommendations", "Raw JSON"]
overview, findings_tab, tls_tab, certificate_tab, recom_tab, raw_tab = st.tabs(NAMES)


# ========================================================================
# Overview tab
# ========================================================================
with overview:
    st.markdown("#### Risk scores")
    st.caption("Scores range from 10 (secure) to 100 (vulnerable). Higher scores indicate greater risk.")

    # Score bar graph
    score_rows = []
    for category, category_result in risk_scores.items():
        score = category_result.get("score")
        score_rows.append({"Category": del_underscore(category), "Score": score})

    if score_rows:
        st.bar_chart(score_rows, x="Category", y="Score", y_label="Risk score (10–100)", color="#FF7E7E")
    else:
        st.info("No assessed risk scores are available to chart.")

    # Show unassessed categories
    unassessed_categories = []
    for category, category_result in risk_scores.items():
        if category_result.get("status") == "unassessed":
            unassessed_categories.append(del_underscore(category))

    if unassessed_categories:
        st.caption("Not shown because there was insufficient evidence to score: " + ", ".join(unassessed_categories))
    st.divider()

    # Show HTTP/HTTPS 
    http_result = result.get("http") or {}
    https_result = result.get("https") or {}
    statuses = st.columns(2)
    statuses[0].metric(
        "HTTP",
        "Available" if http_result.get("supported") else "Unavailable / unknown",
        help=f"Port {http_result.get('port', 80)}",
    )
    statuses[1].metric(
        "HTTPS",
        "Available" if https_result.get("supported") else "Unavailable / unknown",
        help=f"Port {https_result.get('port', result['port'])}",
    )
    st.divider()

    # Show findings summary
    findings = result.get("findings") or []
    severity_counts = {}
    for finding in findings:
        severity = finding.get("severity") or "Unknown"
        severity_counts[severity] = severity_counts.get(severity, 0) + 1

    st.markdown("#### Findings summary")
    summary_columns = st.columns(4)
    summary_columns[0].metric("Total findings", len(findings))
    summary_columns[1].metric("High / critical", severity_counts.get("High", 0) + severity_counts.get("Critical", 0))
    summary_columns[2].metric("Medium", severity_counts.get("Medium", 0))
    summary_columns[3].metric("Unknown", severity_counts.get("Unknown", 0))

    if not findings:
        st.success("No vulnerability findings were reported by this scan.")


# =======================================================================
# Findings / details tab
# =======================================================================
with findings_tab:
    findings = result.get("findings") or []
    if findings:
        # Creates summary table
        rows = []
        for f in findings:
            rows.append({
                "Category": del_underscore(f.get("category", "unknown")),
                "Finding": del_underscore(f.get("type", "unknown")),
                "Severity": (f.get("severity") or "Unknown"),
                "Confidence": (f.get("confidence") or "Unknown"),
                "Details": f.get("detail", ""),
            })
        st.dataframe(rows, use_container_width=True, hide_index=True)

        # Show each finding in an expander
        st.markdown("#### Findings details")
        for index, finding in enumerate(findings, 1):
            severity = finding.get("severity") or "Unknown"
            title = f"{index}. {severity.upper()} - {del_underscore(finding.get('type', 'unknown'))}"
            
            # Inside expander
            with st.expander(title):
                st.write(finding.get("detail", "No description provided."))
                st.caption(
                    f"Category: {finding.get('category', 'unknown')} | "
                    f"Confidence: {finding.get('confidence', 'unknown')}"
                )
                st.json(finding.get("evidence") or {})
    else:
        st.success("No findings were reported by this scan.")


# =======================================================================
# TLS & Ciphers tab
# =======================================================================
with tls_tab:
    st.markdown("#### TLS protocol support")
    tls_versions = result.get("tls_versions") or []
    if tls_versions:
        rows = []
        for item in tls_versions:
            match (item.get("supported")):
                case True:
                    sup_msg = "Supported"
                case False:
                    sup_msg = "Not supported"
                case _:
                    sup_msg = "Unknown"
                
            rows.append({
                "Protocol": item.get("name", "unknown"),
                "Supported": sup_msg,
                "Negotiated cipher": (item.get("facts") or {}).get("cipher_name", "—"),
                "Status": item.get("status", "unknown"),
                "Reason": item.get("reason") or "",
            })
        st.dataframe(rows, use_container_width=True,hide_index=True)
    else:
        st.info("No TLS-version results are available.")

    st.markdown("#### Weak cipher probes")
    ciphers = result.get("ciphers") or {}
    supported_ciphers = ciphers.get("supported") or []
    rejected_ciphers = ciphers.get("rejected") or []

    cipher_columns = st.columns(2)
    with cipher_columns[0]:
        st.markdown("**Supported**")
        if supported_ciphers:
            st.dataframe(supported_ciphers, use_container_width=True, hide_index=True)
        else:
            st.write("None reported.")

    with cipher_columns[1]:
        st.markdown("**Rejected or inconclusive**")
        if rejected_ciphers:
            st.dataframe(rejected_ciphers, use_container_width=True, hide_index=True)
        else:
            st.write("None reported.")


# =======================================================================
# Certificate tab
# =======================================================================
with certificate_tab:
    certificate = result.get("certificate") or {}

    match certificate.get("trusted"):
        case True:
            trust = "Trusted"
        case False:
            trust = "Not trusted"
        case _:
            trust = "Unknown"
    
    st.metric("Certificate trust", trust)
    cert_details = certificate.get("certificate_details") or {}
    if cert_details:
        st.json(cert_details)
    else:
        st.info("Certificate details are unavailable.")

    if certificate.get("details"):
        with st.expander("View certificate PEM"):
            st.code(certificate["details"])


# =======================================================================
# Recommendations tab
# =======================================================================
with recom_tab:
    st.markdown("#### Recommendations")
    with st.expander("View general recommendations"):
        st.markdown(
            """
            - Ensure certificates are valid, trusted, and use strong signature algorithms.
            - Regularly update and patch server software to mitigate known vulnerabilities.
            - Consider implementing post-quantum forward secrecy to protect past communications.
            """
        )

    for type, recoms in result.get("recommendations", {}).items():
        with st.expander(f"Recommendations for {del_underscore(type)}", expanded=True):
            for rec in recoms:
                st.markdown(f"- {rec}")

# =======================================================================
# Raw JSON tab
# =======================================================================
with raw_tab:
    st.markdown("#### Raw JSON output")
    st.json(result)