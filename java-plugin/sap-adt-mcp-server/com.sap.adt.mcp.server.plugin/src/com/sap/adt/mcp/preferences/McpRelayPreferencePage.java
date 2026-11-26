package com.sap.adt.mcp.preferences;

import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

import org.eclipse.jface.preference.PreferencePage;
import org.eclipse.swt.SWT;
import org.eclipse.swt.layout.GridData;
import org.eclipse.swt.layout.GridLayout;
import org.eclipse.swt.widgets.Button;
import org.eclipse.swt.widgets.Combo;
import org.eclipse.swt.widgets.Composite;
import org.eclipse.swt.widgets.Control;
import org.eclipse.swt.widgets.Group;
import org.eclipse.swt.widgets.Label;
import org.eclipse.swt.widgets.Table;
import org.eclipse.swt.widgets.TableItem;
import org.eclipse.swt.widgets.Text;
import org.eclipse.ui.IWorkbench;
import org.eclipse.ui.IWorkbenchPreferencePage;

import com.sap.adt.mcp.server.ErrorDetail;
import com.sap.adt.mcp.server.LocalPolicy;
import com.sap.adt.mcp.tools.ToolCatalog;

/**
 * Preferences → MCP Relay: the settings of this plugin that apply to every relay connection and every paired
 * desktop. Permissions of one paired desktop are set in the SAP ADT Relay view (its context menu), because they
 * belong to that pairing.
 */
public class McpRelayPreferencePage extends PreferencePage implements IWorkbenchPreferencePage {
    private Button readOnly;
    private Button allTools;
    private Table tools;
    private Text patterns;
    private Button allowUnencrypted;
    private Combo errorDetail;
    private Combo errorDetailUnencrypted;
    private Button localAllowed;
    private Text localPort;
    private Button localAutoStart;
    private Button localRequireToken;
    private Label localTokenWarning;

    @Override
    public void init(IWorkbench workbench) {
        setDescription("Settings for every relay connection and every paired desktop of this Eclipse, and for Local mode. "
                + "Permissions for a single paired desktop are in the SAP ADT Relay view: right-click the desktop.");
    }

    @Override
    protected Control createContents(Composite parent) {
        Composite page = new Composite(parent, SWT.NONE);
        GridLayout layout = new GridLayout(1, false);
        layout.marginWidth = 0;
        page.setLayout(layout);
        boolean locked = LocalPolicyStore.locked();
        if (locked) {
            Label notice = new Label(page, SWT.WRAP);
            notice.setText("Locked by your administrator. These values cannot be changed here.");
        }
        createPermissions(page, locked);
        createEncryption(page, locked);
        createErrors(page, locked);
        createLocal(page, locked);
        if (locked) noDefaultAndApplyButton();
        return page;
    }

    /** What any relay may do in this Eclipse, on top of the relay's own rules. */
    private void createPermissions(Composite page, boolean locked) {
        LocalPolicy current = LocalPolicyStore.load();
        Group group = new Group(page, SWT.NONE);
        group.setText("Permissions");
        group.setLayout(new GridLayout(1, false));
        group.setLayoutData(new GridData(SWT.FILL, SWT.FILL, true, true));
        wrapped(group, "Limits applied in this Eclipse in addition to the relay's own rules. They can only "
                + "restrict what the relay allows, and they also apply to the local endpoint. Changes apply to the next call.");

        readOnly = new Button(group, SWT.CHECK);
        readOnly.setText("Read-only: allow only tools that read from SAP");
        readOnly.setSelection(current.readOnly());

        allTools = new Button(group, SWT.CHECK);
        allTools.setText(ToolLabels.ALL_TOOLS_LABEL);
        allTools.setSelection(current.allowedTools() == null);
        allTools.addListener(SWT.Selection, event -> tools.setEnabled(!allTools.getSelection() && !locked));

        tools = new Table(group, SWT.BORDER | SWT.CHECK | SWT.V_SCROLL);
        GridData toolData = new GridData(SWT.FILL, SWT.FILL, true, true);
        toolData.heightHint = 140;
        tools.setLayoutData(toolData);
        ToolCatalog catalog = ToolCatalog.bundled();
        for (String name : new TreeSet<>(catalog.names())) {
            TableItem item = new TableItem(tools, SWT.NONE);
            item.setText(ToolLabels.label(catalog, name));
            item.setData(name);
            item.setChecked(ToolLabels.checked(catalog, current.allowedTools(), name));
        }
        tools.setEnabled(current.allowedTools() != null && !locked);

        wrapped(group, "Package patterns (comma or line separated, for example Z*, /NS/*). Empty means no local "
                + "package restriction. With patterns, only tools that work on a known package are allowed.");
        patterns = new Text(group, SWT.BORDER | SWT.MULTI | SWT.WRAP | SWT.V_SCROLL);
        GridData patternData = new GridData(SWT.FILL, SWT.FILL, true, false);
        patternData.heightHint = 50;
        patterns.setLayoutData(patternData);
        patterns.setText(String.join(", ", current.packagePatterns()));

        readOnly.setEnabled(!locked);
        allTools.setEnabled(!locked);
        patterns.setEditable(!locked);
    }

    /** Whether this Eclipse still answers unencrypted relay calls. */
    private void createEncryption(Composite page, boolean locked) {
        Group group = new Group(page, SWT.NONE);
        group.setText("Encryption");
        group.setLayout(new GridLayout(1, false));
        group.setLayoutData(new GridData(SWT.FILL, SWT.TOP, true, false));
        allowUnencrypted = new Button(group, SWT.CHECK);
        allowUnencrypted.setText("Allow unencrypted relay calls");
        allowUnencrypted.setSelection(LocalPolicyStore.allowUnencrypted());
        allowUnencrypted.setEnabled(!locked);
        wrapped(group, "When off, this Eclipse only answers end-to-end encrypted requests from paired desktops. "
                + "A compromised relay can then neither read nor send SAP calls.");
    }

    /** How much of a SAP error reaches the caller. Entry 0 is "default"; the others follow {@link ErrorDetail}. */
    private void createErrors(Composite page, boolean locked) {
        Group group = new Group(page, SWT.NONE);
        group.setText("SAP error detail");
        group.setLayout(new GridLayout(1, false));
        group.setLayoutData(new GridData(SWT.FILL, SWT.TOP, true, false));
        errorDetail = new Combo(group, SWT.READ_ONLY);
        errorDetail.setItems("Default", "none", "sap", "full");
        ErrorDetail configured = LocalPolicyStore.configuredErrorDetail();
        errorDetail.select(configured == null ? 0 : configured.ordinal() + 1);
        errorDetail.setEnabled(!locked);
        wrapped(group, "What a failed tool call tells the caller in Local mode and on end-to-end encrypted streams "
                + "from paired desktops. none: a fixed text. sap: SAP's message, error type, message key, HTTP status "
                + "and whether anything changed. full: sap plus a short excerpt of an answer that is not an ADT "
                + "error. Default: sap. Changes apply to the next call.");
        Label unencrypted = new Label(group, SWT.NONE);
        unencrypted.setText("Unencrypted relay calls:");
        errorDetailUnencrypted = new Combo(group, SWT.READ_ONLY);
        errorDetailUnencrypted.setItems("Default (none)", "none", "sap", "full");
        ErrorDetail configuredUnencrypted = LocalPolicyStore.configuredUnencryptedErrorDetail();
        errorDetailUnencrypted.select(configuredUnencrypted == null ? 0 : configuredUnencrypted.ordinal() + 1);
        errorDetailUnencrypted.setEnabled(!locked);
        wrapped(group, "Warning: the relay can read legacy (unencrypted) calls and their results, so anything above "
                + "none shows SAP error texts (object names, users, messages) to the relay. This setting is separate "
                + "from the one above and is not changed by it. Default: none."
                + " It has no effect while \"Allow unencrypted relay calls\" is off.");
    }

    /** Local mode: whether it may be used, its port and auto-start, and the permissions of the local endpoint. */
    private void createLocal(Composite page, boolean locked) {
        LocalEndpointSettings settings = LocalPolicyStore.localSettings();
        Group group = new Group(page, SWT.NONE);
        group.setText("Local mode");
        group.setLayout(new GridLayout(2, false));
        group.setLayoutData(new GridData(SWT.FILL, SWT.TOP, true, false));
        localAllowed = new Button(group, SWT.CHECK);
        localAllowed.setText("Allow Local mode");
        localAllowed.setSelection(LocalPolicyStore.localAllowed());
        localAllowed.setEnabled(!locked);
        localAllowed.setLayoutData(new GridData(SWT.FILL, SWT.CENTER, true, false, 2, 1));
        Label portLabel = new Label(group, SWT.NONE);
        portLabel.setText("Port (1024 to 65535):");
        localPort = new Text(group, SWT.BORDER);
        localPort.setText(Integer.toString(settings.port()));
        localPort.setTextLimit(5);
        localAutoStart = new Button(group, SWT.CHECK);
        localAutoStart.setText("Start the local endpoint when the view opens with a valid project");
        localAutoStart.setSelection(settings.autoStart());
        localAutoStart.setLayoutData(new GridData(SWT.FILL, SWT.CENTER, true, false, 2, 1));
        localRequireToken = new Button(group, SWT.CHECK);
        localRequireToken.setText("Require a bearer token for the local endpoint");
        localRequireToken.setSelection(LocalPolicyStore.localRequireToken());
        localRequireToken.setEnabled(!locked);
        localRequireToken.setLayoutData(new GridData(SWT.FILL, SWT.CENTER, true, false, 2, 1));
        localRequireToken.addListener(SWT.Selection, event -> showTokenWarning());
        localTokenWarning = new Label(group, SWT.WRAP);
        localTokenWarning.setText("Warning: without a token, any program or user on this computer can call SAP through "
                + "this endpoint with your SAP session. Web pages stay blocked (Host and Origin checks). The permissions "
                + "of the local endpoint still apply. The token is kept, so switching this back on reuses it.");
        GridData warningData = new GridData(SWT.FILL, SWT.TOP, true, false, 2, 1);
        warningData.widthHint = 420;
        localTokenWarning.setLayoutData(warningData);
        showTokenWarning();
        Button permissions = new Button(group, SWT.PUSH);
        permissions.setText("Local Endpoint Permissions...");
        permissions.setEnabled(!locked);
        permissions.addListener(SWT.Selection, event -> DesktopPermissionsDialog.editLocalEndpoint(getShell()));
        permissions.setLayoutData(new GridData(SWT.LEFT, SWT.CENTER, false, false, 2, 1));
        Label hint = new Label(group, SWT.WRAP);
        hint.setText("Local mode serves MCP on 127.0.0.1 to Claude Code, protected by a bearer token unless you switch that off below. A port change applies the "
                + "next time the endpoint starts; if the port is taken, the start fails instead of choosing another. "
                + "Until its own permissions are saved, the local endpoint is read-only. Modes are switched in the "
                + "SAP ADT Relay view.");
        GridData hintData = new GridData(SWT.FILL, SWT.TOP, true, false, 2, 1);
        hintData.widthHint = 420;
        hint.setLayoutData(hintData);
    }

    /** Shows the warning while the token requirement is unticked. */
    private void showTokenWarning() {
        boolean visible = !localRequireToken.getSelection();
        localTokenWarning.setVisible(visible);
        ((GridData) localTokenWarning.getLayoutData()).exclude = !visible;
        localTokenWarning.getParent().getParent().layout(true, true);
    }

    private static void wrapped(Composite parent, String text) {
        Label label = new Label(parent, SWT.WRAP);
        label.setText(text);
        GridData data = new GridData(SWT.FILL, SWT.TOP, true, false);
        data.widthHint = 420;
        label.setLayoutData(data);
    }

    @Override
    protected void performDefaults() {
        readOnly.setSelection(false);
        allTools.setSelection(true);
        tools.setEnabled(false);
        for (TableItem item : tools.getItems()) item.setChecked(true);
        patterns.setText("");
        allowUnencrypted.setSelection(true);
        errorDetail.select(0);
        errorDetailUnencrypted.select(0);
        localAllowed.setSelection(true);
        localPort.setText(Integer.toString(LocalEndpointSettings.DEFAULT_PORT));
        localAutoStart.setSelection(false);
        localRequireToken.setSelection(true);
        showTokenWarning();
        super.performDefaults();
    }

    @Override
    public boolean performOk() {
        if (LocalPolicyStore.locked()) return true;
        try {
            List<String> parsed = LocalPolicy.parsePatterns(patterns.getText());
            int port;
            try {
                port = Integer.parseInt(localPort.getText().strip());
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException("The port must be a number between "
                        + LocalEndpointSettings.MIN_PORT + " and " + LocalEndpointSettings.MAX_PORT + ".");
            }
            if (!LocalEndpointSettings.validPort(port)) {
                throw new IllegalArgumentException("The port must be between " + LocalEndpointSettings.MIN_PORT
                        + " and " + LocalEndpointSettings.MAX_PORT + ".");
            }
            Set<String> selected = null;
            if (!allTools.getSelection()) {
                selected = new LinkedHashSet<>();
                for (TableItem item : tools.getItems()) {
                    if (item.getChecked()) selected.add((String) item.getData());
                }
            }
            LocalPolicyStore.save(readOnly.getSelection(), selected, parsed);
            LocalPolicyStore.saveAllowUnencrypted(allowUnencrypted.getSelection());
            LocalPolicyStore.saveLocalAllowed(localAllowed.getSelection());
            LocalPolicyStore.saveLocalRequireToken(localRequireToken.getSelection());
            LocalPolicyStore.localSettings().savePort(port);
            LocalPolicyStore.localSettings().saveAutoStart(localAutoStart.getSelection());
            if (errorDetail.getSelectionIndex() <= 0) {
                LocalPolicyStore.resetErrorDetail();
            } else {
                LocalPolicyStore.saveErrorDetail(ErrorDetail.values()[errorDetail.getSelectionIndex() - 1]);
            }
            if (errorDetailUnencrypted.getSelectionIndex() <= 0) {
                LocalPolicyStore.resetUnencryptedErrorDetail();
            } else {
                LocalPolicyStore.saveUnencryptedErrorDetail(
                        ErrorDetail.values()[errorDetailUnencrypted.getSelectionIndex() - 1]);
            }
            setErrorMessage(null);
            return true;
        } catch (IllegalArgumentException e) {
            setErrorMessage(e.getMessage());
            return false;
        } catch (IllegalStateException e) {
            setErrorMessage("The settings could not be saved.");
            return false;
        }
    }
}
