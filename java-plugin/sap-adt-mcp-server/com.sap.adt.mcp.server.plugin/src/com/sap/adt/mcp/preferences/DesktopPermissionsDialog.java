package com.sap.adt.mcp.preferences;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

import org.eclipse.jface.dialogs.Dialog;
import org.eclipse.jface.dialogs.IDialogConstants;
import org.eclipse.jface.dialogs.MessageDialog;
import org.eclipse.swt.SWT;
import org.eclipse.swt.layout.GridData;
import org.eclipse.swt.layout.GridLayout;
import org.eclipse.swt.widgets.Button;
import org.eclipse.swt.widgets.Composite;
import org.eclipse.swt.widgets.Control;
import org.eclipse.swt.widgets.Label;
import org.eclipse.swt.widgets.Shell;
import org.eclipse.swt.widgets.Table;
import org.eclipse.swt.widgets.TableItem;
import org.eclipse.swt.widgets.Text;

import com.sap.adt.mcp.server.LocalPolicy;
import com.sap.adt.mcp.tools.ToolCatalog;

/**
 * The three permission settings for one paired desktop. Whatever is set here applies in addition to the global
 * permissions, so it can only restrict further; leaving a setting at its default means "same as global".
 * Opened from the SAP ADT Relay view through {@link #edit}.
 */
public final class DesktopPermissionsDialog extends Dialog {
    private static final int SAME_AS_GLOBAL_ID = IDialogConstants.CLIENT_ID + 1;

    /** What the user chose. {@code tools == null} means all tools. */
    record Values(boolean sameAsGlobal, boolean readOnly, Set<String> tools, List<String> patterns) {
        static Values same() {
            return new Values(true, false, null, List.of());
        }

        static Values of(LocalPolicy policy) {
            boolean custom = policy.readOnly() || policy.allowedTools() != null || !policy.packagePatterns().isEmpty();
            return custom ? new Values(false, policy.readOnly(), policy.allowedTools(), policy.packagePatterns()) : same();
        }
    }

    private final String title;
    private final String intro;
    private final String resetLabel;
    /** The Local endpoint profile has no "unset" state that means "no restriction", so it always saves what is shown. */
    private final boolean alwaysExplicit;
    private final Values initial;
    private Button readOnly;
    private Button allTools;
    private Table tools;
    private Text patterns;
    private Values result;

    DesktopPermissionsDialog(Shell parent, String desktopLabel, String shortFingerprint, Values initial) {
        this(parent, "Permissions for " + desktopLabel,
                desktopLabel + " (key " + shortFingerprint + "). These settings apply in addition to the global "
                        + "permissions and can only restrict further. A setting left at its default is the same as global.",
                "Same as global", false, initial);
    }

    private DesktopPermissionsDialog(Shell parent, String title, String intro, String resetLabel,
            boolean alwaysExplicit, Values initial) {
        super(parent);
        this.title = title;
        this.intro = intro;
        this.resetLabel = resetLabel;
        this.alwaysExplicit = alwaysExplicit;
        this.initial = initial;
    }

    /**
     * Opens the dialog for the Local endpoint (Local mode) and saves the choice at once. The profile applies in
     * addition to the global permissions. A profile that was never saved is read-only (D5), so write tools must be
     * switched on here on purpose.
     *
     * @return true if new permissions were saved
     */
    public static boolean editLocalEndpoint(Shell parent) {
        String title = "Permissions for the local endpoint";
        if (LocalPolicyStore.locked()) {
            MessageDialog.openInformation(parent, title,
                    "The permissions are locked by your administrator and cannot be changed here.");
            return false;
        }
        LocalPolicy current = LocalPolicyStore.loadLocalProfile();
        Values start = new Values(false, current.readOnly(), current.allowedTools(), current.packagePatterns());
        DesktopPermissionsDialog dialog = new DesktopPermissionsDialog(parent, title,
                "Claude Code reaches this Eclipse through the local endpoint. These settings apply in addition to the "
                        + "global permissions (Preferences > MCP Relay) and can only restrict further. Until you save "
                        + "them, the local endpoint is read-only.",
                "Reset to read-only", true, start);
        if (dialog.open() != OK || dialog.result() == null) return false;
        Values chosen = dialog.result();
        try {
            if (chosen.sameAsGlobal()) {
                LocalPolicyStore.resetLocalProfile();
            } else {
                LocalPolicyStore.saveLocalProfile(chosen.readOnly(), chosen.tools(), chosen.patterns());
            }
            return true;
        } catch (IllegalArgumentException | IllegalStateException e) {
            MessageDialog.openError(parent, title, "The permissions could not be saved.");
            return false;
        }
    }

    /** One line for the view: what the local endpoint may do, global permissions included. */
    public static String localSummary() {
        return LocalPolicyStore.effectiveLocal().summary().replaceFirst("^Local permissions", "Local endpoint");
    }

    /**
     * Opens the dialog for one paired desktop and saves the choice at once.
     *
     * @return true if new permissions were saved
     */
    public static boolean edit(Shell parent, String keyFingerprint, String label, String shortFingerprint) {
        if (LocalPolicyStore.locked()) {
            MessageDialog.openInformation(parent, "Permissions for " + label,
                    "The permissions are locked by your administrator and cannot be changed here.");
            return false;
        }
        Values start = Values.of(LocalPolicyStore.loadDesktop(keyFingerprint));
        DesktopPermissionsDialog dialog = new DesktopPermissionsDialog(parent, label, shortFingerprint, start);
        if (dialog.open() != OK || dialog.result() == null) return false;
        Values chosen = dialog.result();
        try {
            if (chosen.sameAsGlobal()) {
                LocalPolicyStore.resetDesktop(keyFingerprint);
            } else {
                LocalPolicyStore.saveDesktop(keyFingerprint, chosen.readOnly(), chosen.tools(), chosen.patterns());
            }
            return true;
        } catch (IllegalArgumentException | IllegalStateException e) {
            MessageDialog.openError(parent, "Permissions for " + label, "The permissions could not be saved.");
            return false;
        }
    }

    /** One line for a table: "Same as global", or what this desktop restricts further. */
    public static String summary(String keyFingerprint) {
        Values values = Values.of(LocalPolicyStore.loadDesktop(keyFingerprint));
        if (values.sameAsGlobal()) return "Same as global";
        List<String> parts = new ArrayList<>();
        if (values.readOnly()) parts.add("read-only");
        if (values.tools() != null) parts.add(values.tools().size() + (values.tools().size() == 1 ? " tool" : " tools"));
        if (!values.patterns().isEmpty()) parts.add(String.join(", ", values.patterns()));
        return String.join(" · ", parts);
    }

    /** The chosen values after OK or "Same as global"; null after Cancel. */
    Values result() {
        return result;
    }

    @Override
    protected void configureShell(Shell shell) {
        super.configureShell(shell);
        shell.setText(title);
    }

    @Override
    protected Control createDialogArea(Composite parent) {
        Composite area = (Composite) super.createDialogArea(parent);
        Label introLabel = new Label(area, SWT.WRAP);
        introLabel.setText(intro);
        GridData introData = new GridData(SWT.FILL, SWT.CENTER, true, false);
        introData.widthHint = 420;
        introLabel.setLayoutData(introData);

        readOnly = new Button(area, SWT.CHECK);
        readOnly.setText(alwaysExplicit ? "Read-only: allow only tools that read from SAP" : "Read-only for this desktop");
        readOnly.setSelection(initial.readOnly());

        allTools = new Button(area, SWT.CHECK);
        allTools.setText(ToolLabels.ALL_TOOLS_LABEL + " (that the global permissions allow)");
        allTools.setSelection(initial.tools() == null);
        allTools.addListener(SWT.Selection, event -> tools.setEnabled(!allTools.getSelection()));

        tools = new Table(area, SWT.BORDER | SWT.CHECK | SWT.V_SCROLL);
        GridData toolData = new GridData(SWT.FILL, SWT.FILL, true, true);
        toolData.heightHint = 160;
        tools.setLayoutData(toolData);
        ToolCatalog catalog = ToolCatalog.bundled();
        for (String name : new TreeSet<>(catalog.names())) {
            TableItem item = new TableItem(tools, SWT.NONE);
            item.setText(ToolLabels.label(catalog, name));
            item.setData(name);
            item.setChecked(ToolLabels.checked(catalog, initial.tools(), name));
        }
        tools.setEnabled(initial.tools() != null);

        Label patternLabel = new Label(area, SWT.WRAP);
        patternLabel.setText("Package patterns (for example Z*, /NS/*). Empty means the same as global.");
        patterns = new Text(area, SWT.BORDER | SWT.MULTI | SWT.WRAP | SWT.V_SCROLL);
        GridData patternData = new GridData(SWT.FILL, SWT.FILL, true, false);
        patternData.heightHint = 50;
        patterns.setLayoutData(patternData);
        patterns.setText(String.join(", ", initial.patterns()));
        return area;
    }

    @Override
    protected void createButtonsForButtonBar(Composite parent) {
        createButton(parent, SAME_AS_GLOBAL_ID, resetLabel, false);
        createButton(parent, IDialogConstants.OK_ID, IDialogConstants.OK_LABEL, true);
        createButton(parent, IDialogConstants.CANCEL_ID, IDialogConstants.CANCEL_LABEL, false);
    }

    @Override
    protected void buttonPressed(int buttonId) {
        if (buttonId == SAME_AS_GLOBAL_ID) {
            result = Values.same();
            setReturnCode(OK);
            close();
            return;
        }
        super.buttonPressed(buttonId);
    }

    @Override
    protected void okPressed() {
        List<String> parsed;
        try {
            parsed = LocalPolicy.parsePatterns(patterns.getText());
        } catch (IllegalArgumentException e) {
            org.eclipse.jface.dialogs.MessageDialog.openError(getShell(), "Package patterns", e.getMessage());
            return;
        }
        Set<String> selected = null;
        if (!allTools.getSelection()) {
            selected = new LinkedHashSet<>();
            for (TableItem item : tools.getItems()) {
                if (item.getChecked()) selected.add((String) item.getData());
            }
        }
        boolean none = !alwaysExplicit && !readOnly.getSelection() && selected == null && parsed.isEmpty();
        result = none ? Values.same() : new Values(false, readOnly.getSelection(), selected, parsed);
        super.okPressed();
    }
}
