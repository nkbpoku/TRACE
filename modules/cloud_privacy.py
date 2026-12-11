"""Privacy and evidence-handling guidance."""

def render_cloud_privacy(result):
    return """
    <section id="cloud-privacy">
        <h2>Privacy and Evidence Handling</h2>
        <table>
            <tr><th>Control</th><th>Guidance</th></tr>
            <tr><td>Authorisation</td>
                <td>Examine authorised evidence only.</td></tr>
            <tr><td>Evidence preservation</td>
                <td>Retain original evidence unchanged.</td></tr>
            <tr><td>Report distribution</td>
                <td>Review reports for sensitive information.</td></tr>
            <tr><td>Redaction</td>
                <td>Apply redaction to derivative reports only.</td></tr>
            <tr><td>Data retention</td>
                <td>Follow applicable evidence retention policies.</td></tr>
        </table>
        <p>Automatic redaction is not currently implemented.</p>
    </section>
    """
