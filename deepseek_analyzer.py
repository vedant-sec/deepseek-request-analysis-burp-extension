# -*- coding: utf-8 -*-
"""
DeepSeek Request Analyzer - Burp Suite Extension (Jython)
-----------------------------------------------------------
Two modes, both via right-click:

1) "Send to DeepSeek" - single request/response -> detailed analysis
   (vuln classes, interesting params, next steps) in a popup window.

2) "Send batch to DeepSeek (Triage)" - select MULTIPLE requests (e.g.
   ctrl/cmd-click or drag-select in Proxy history / site map), then
   right click -> get back a ranked list of which ones look most worth
   your time, with reasons and suggested next steps. Each request/
   response is truncated per-item so the batch stays a single, cheap
   API call.

SETUP
1. Download Jython standalone jar (jython-standalone-2.7.3.jar)
   https://www.jython.org/download
2. In Burp: Extender -> Options -> Python Environment -> point to that jar
3. Extender -> Extensions -> Add -> Extension type: Python -> select this file
4. A new "DeepSeek" tab appears in Burp - paste your DeepSeek API key there
   (get one at https://platform.deepseek.com/api_keys) and click Save.
5. Select one or more requests in Proxy/Repeater/Target, right click ->
   "Send to DeepSeek" (single) or "Send batch to DeepSeek (Triage)" (multi)

NOTES
- Uses Java's HttpURLConnection (no external pip installs needed in Jython).
- API key is stored via Burp's persistent extension settings (survives restarts,
  stored in Burp's project/user config - not synced anywhere else).
- Batch mode caps at MAX_BATCH_REQUESTS messages and truncates each
  request/response body independently (see constants below) to keep the
  single API call cheap and within context limits.
"""

from burp import IBurpExtender, IContextMenuFactory, ITab
from javax.swing import (JMenuItem, JPanel, JLabel, JTextField, JButton,
                          JTextArea, JScrollPane, JFrame, BoxLayout,
                          SwingUtilities, JPasswordField, Box)
from java.awt import BorderLayout, Dimension, FlowLayout
from java.awt.event import ActionListener
from java.io import BufferedReader, InputStreamReader, OutputStreamWriter
from java.net import URL, HttpURLConnection
from java.lang import Thread, Runnable, String
from array import array
import json

SETTING_KEY = "deepseek_api_key"
DEEPSEEK_URL = "https://api.deepseek.com/chat/completions"

# Batch/triage tuning - keep this sane so one batch call doesn't blow context
MAX_BATCH_REQUESTS = 25          # hard cap on how many messages we'll send in one go
PER_REQUEST_BODY_CHARS = 1200    # truncate each request body to this many chars
PER_REQUEST_RESPONSE_CHARS = 1500  # truncate each response body to this many chars

SYSTEM_PROMPT = (
    "You are a senior web application security researcher helping with "
    "bug bounty testing. You will be given a raw HTTP request (and possibly "
    "its response). Analyze it for: potential vulnerability classes worth "
    "testing (IDOR, auth/access control, injection, SSRF, CORS, business "
    "logic, mass assignment, etc.), specific parameters/headers/endpoints "
    "that look interesting and why, and concrete next testing steps or "
    "payload ideas. Be specific and concise. Use short bullet points, no "
    "fluff, no generic disclaimers."
)

TRIAGE_SYSTEM_PROMPT = (
    "You are a senior web application security researcher triaging a batch "
    "of HTTP requests/responses from bug bounty recon for a human who has "
    "limited time and needs to know exactly where to look first. You will "
    "be given N numbered requests, each with its method, URL, a truncated "
    "request body, and a truncated response (status code + truncated body) "
    "when available.\n\n"
    "Rank the requests from MOST to LEAST worth manually testing. Do not "
    "rank every single one in detail - focus your write-up on the top "
    "candidates and just list the rest briefly at the end as low priority.\n\n"
    "For each request in your top picks, output in this format:\n"
    "#<index> [<confidence: High/Medium/Low>] <METHOD> <short URL path>\n"
    "  Why: <1-3 concise bullet reasons - specific params/headers/endpoint "
    "patterns/status codes that stood out>\n"
    "  Try: <1-2 concrete next testing steps or payload ideas>\n\n"
    "Then a final line: 'Low priority: #x, #y, ...' listing indices not "
    "worth digging into right now, with a very short reason each.\n\n"
    "Be specific and reference the actual params/paths/headers you saw - "
    "no generic advice, no disclaimers, no fluff."
)


class BurpExtender(IBurpExtender, IContextMenuFactory, ITab):

    def registerExtenderCallbacks(self, callbacks):
        self._callbacks = callbacks
        self._helpers = callbacks.getHelpers()
        callbacks.setExtensionName("DeepSeek Request Analyzer")

        # ---- Settings tab UI ----
        self._panel = JPanel()
        self._panel.setLayout(BoxLayout(self._panel, BoxLayout.Y_AXIS))

        row = JPanel(FlowLayout(FlowLayout.LEFT))
        row.add(JLabel("DeepSeek API Key:"))
        self._key_field = JPasswordField(40)
        saved_key = callbacks.loadExtensionSetting(SETTING_KEY)
        if saved_key:
            self._key_field.setText(unicode(saved_key).strip())
        row.add(self._key_field)

        save_btn = JButton("Save")
        save_btn.addActionListener(self.SaveKeyListener(self))
        row.add(save_btn)
        self._panel.add(row)

        info = JTextArea(
            "1) Paste your DeepSeek API key above and click Save.\n"
            "2) Single request: right click a request -> 'Send to DeepSeek'.\n"
            "3) Multiple requests: select several (ctrl/cmd-click or drag-\n"
            "   select in Proxy history / site map), right click -> \n"
            "   'Send batch to DeepSeek (Triage)' for a ranked shortlist.\n"
            "4) Results open in a popup window (also logged below).\n"
        )
        info.setEditable(False)
        info.setOpaque(False)
        self._panel.add(info)

        self._log_area = JTextArea(30, 100)
        self._log_area.setEditable(False)
        self._panel.add(JScrollPane(self._log_area))

        callbacks.addSuiteTab(self)
        callbacks.registerContextMenuFactory(self)

        self._log("DeepSeek Request Analyzer loaded.")

    # ---- ITab ----
    def getTabCaption(self):
        return "DeepSeek"

    def getUiComponent(self):
        return self._panel

    def _log(self, msg):
        self._log_area.append(msg + "\n")

    class SaveKeyListener(ActionListener):
        def __init__(self, ext):
            self.ext = ext

        def actionPerformed(self, event):
            raw_key = String(self.ext._key_field.getPassword())
            key = unicode(raw_key).strip()
            self.ext._key_field.setText(key)
            self.ext._callbacks.saveExtensionSetting(SETTING_KEY, key)
            if not key.startswith(u"sk-"):
                self.ext._log("API key saved (%d chars) - warning: DeepSeek keys usually start with 'sk-', double check you copied it correctly." % len(key))
            else:
                self.ext._log("API key saved (%d chars)." % len(key))

    # ---- Context menu ----
    def createMenuItems(self, invocation):
        items = []
        single_item = JMenuItem("Send to DeepSeek", actionPerformed=lambda e: self._handle_single(invocation))
        items.append(single_item)

        batch_item = JMenuItem("Send batch to DeepSeek (Triage)", actionPerformed=lambda e: self._handle_batch(invocation))
        items.append(batch_item)

        return items

    def _get_key_or_warn(self):
        key = unicode(String(self._key_field.getPassword())).strip()
        if not key:
            self._log("Set your DeepSeek API key in the DeepSeek tab first.")
            return None
        return key

    def _handle_single(self, invocation):
        messages = invocation.getSelectedMessages()
        if not messages:
            self._log("No request selected.")
            return

        key = self._get_key_or_warn()
        if not key:
            return

        # Run in background thread so Burp UI doesn't freeze
        t = Thread(self.AnalyzeRunnable(self, messages[0], key))
        t.start()

    def _handle_batch(self, invocation):
        messages = invocation.getSelectedMessages()
        if not messages:
            self._log("No requests selected.")
            return

        key = self._get_key_or_warn()
        if not key:
            return

        if len(messages) == 1:
            self._log("Only 1 request selected - running single analysis instead of triage.")
            t = Thread(self.AnalyzeRunnable(self, messages[0], key))
            t.start()
            return

        if len(messages) > MAX_BATCH_REQUESTS:
            self._log("Selected %d requests, but batch cap is %d - only the first %d will be sent."
                       % (len(messages), MAX_BATCH_REQUESTS, MAX_BATCH_REQUESTS))
            messages = messages[:MAX_BATCH_REQUESTS]

        t = Thread(self.TriageRunnable(self, list(messages), key))
        t.start()

    class AnalyzeRunnable(Runnable):
        def __init__(self, ext, message, key):
            self.ext = ext
            self.message = message
            self.key = key

        def run(self):
            ext = self.ext
            try:
                req_bytes = self.message.getRequest()
                request_info = ext._helpers.analyzeRequest(self.message)
                request_str = unicode(ext._helpers.bytesToString(req_bytes))

                resp_bytes = self.message.getResponse()
                response_str = u""
                if resp_bytes:
                    # Truncate long responses so we don't blow context/cost
                    response_str = unicode(ext._helpers.bytesToString(resp_bytes))
                    if len(response_str) > 4000:
                        response_str = response_str[:4000] + u"\n...[truncated]"

                url = unicode(request_info.getUrl().toString())
                ext._log("Sending %s to DeepSeek..." % url)

                user_content = "URL: %s\n\nREQUEST:\n%s" % (url, request_str)
                if response_str:
                    user_content += "\n\nRESPONSE (truncated):\n%s" % response_str

                result = ext._call_deepseek(self.key, user_content)
                ext._log("--- DeepSeek analysis for %s ---\n%s\n" % (url, result))

                SwingUtilities.invokeLater(
                    lambda: ext._show_result_window(url, result)
                )
            except Exception as e:
                ext._log("Error: %s" % str(e))

    def _describe_message(self, index, message):
        """Build a truncated text block for one message, used in batch mode."""
        request_info = self._helpers.analyzeRequest(message)
        url = unicode(request_info.getUrl().toString())
        method = unicode(request_info.getMethod())

        req_bytes = message.getRequest()
        request_str = unicode(self._helpers.bytesToString(req_bytes))
        # Only keep headers + a slice of the body for requests, to save space
        body_offset = request_info.getBodyOffset()
        body_part = request_str[body_offset:]
        if len(body_part) > PER_REQUEST_BODY_CHARS:
            body_part = body_part[:PER_REQUEST_BODY_CHARS] + u"...[truncated]"
        headers = u"\n".join([unicode(h) for h in request_info.getHeaders()])

        block = u"=== #%d %s %s ===\nHeaders:\n%s\nBody:\n%s\n" % (
            index, method, url, headers, body_part
        )

        resp_bytes = message.getResponse()
        if resp_bytes:
            response_info = self._helpers.analyzeResponse(resp_bytes)
            status = response_info.getStatusCode()
            response_str = unicode(self._helpers.bytesToString(resp_bytes))
            resp_body_offset = response_info.getBodyOffset()
            resp_body = response_str[resp_body_offset:]
            if len(resp_body) > PER_REQUEST_RESPONSE_CHARS:
                resp_body = resp_body[:PER_REQUEST_RESPONSE_CHARS] + u"...[truncated]"
            block += u"Response status: %d\nResponse body:\n%s\n" % (status, resp_body)
        else:
            block += u"Response: (none captured)\n"

        return block

    class TriageRunnable(Runnable):
        def __init__(self, ext, messages, key):
            self.ext = ext
            self.messages = messages
            self.key = key

        def run(self):
            ext = self.ext
            try:
                ext._log("Building batch of %d requests for triage..." % len(self.messages))
                blocks = []
                for i, message in enumerate(self.messages):
                    try:
                        blocks.append(ext._describe_message(i + 1, message))
                    except Exception as inner_e:
                        blocks.append(u"=== #%d [error reading message: %s] ===" % (i + 1, unicode(str(inner_e))))

                user_content = u"\n".join(blocks)
                ext._log("Sending batch of %d requests to DeepSeek for triage..." % len(self.messages))

                result = ext._call_deepseek(self.key, user_content, TRIAGE_SYSTEM_PROMPT)
                ext._log("--- DeepSeek triage result (%d requests) ---\n%s\n" % (len(self.messages), result))

                title = u"Triage of %d requests" % len(self.messages)
                SwingUtilities.invokeLater(
                    lambda: ext._show_result_window(title, result)
                )
            except Exception as e:
                ext._log("Error: %s" % str(e))

    def _call_deepseek(self, api_key, user_content, system_prompt=SYSTEM_PROMPT):
        body = json.dumps({
            "model": "deepseek-chat",
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_content},
            ],
            "temperature": 0.3,
        })

        url_obj = URL(DEEPSEEK_URL)
        conn = url_obj.openConnection()
        conn.setRequestMethod("POST")
        conn.setRequestProperty("Content-Type", "application/json")
        conn.setRequestProperty("Authorization", "Bearer %s" % api_key)
        conn.setDoOutput(True)
        conn.setConnectTimeout(30000)
        conn.setReadTimeout(60000)

        body_bytes = bytearray(body.encode("utf-8"))
        out_stream = conn.getOutputStream()
        out_stream.write(body_bytes)
        out_stream.flush()
        out_stream.close()

        status = conn.getResponseCode()
        stream = conn.getInputStream() if status < 400 else conn.getErrorStream()
        reader = BufferedReader(InputStreamReader(stream, "UTF-8"))
        sb = []
        line = reader.readLine()
        while line is not None:
            sb.append(line)
            line = reader.readLine()
        reader.close()
        raw = u"\n".join([unicode(x) for x in sb])

        if status >= 400:
            return "DeepSeek API error (%d): %s" % (status, raw)

        try:
            parsed = json.loads(raw)
            return parsed["choices"][0]["message"]["content"]
        except Exception:
            return "Could not parse DeepSeek response:\n" + raw

    def _show_result_window(self, title, result_text):
        frame = JFrame("DeepSeek Analysis - %s" % title)
        frame.setSize(Dimension(800, 600))
        area = JTextArea(result_text)
        area.setEditable(False)
        area.setLineWrap(True)
        area.setWrapStyleWord(True)
        frame.add(JScrollPane(area), BorderLayout.CENTER)
        frame.setVisible(True)
