package com.sap.adt.mcp.ui;

import java.lang.reflect.InvocationTargetException;
import java.security.GeneralSecurityException;
import java.io.IOException;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.concurrent.CompletionException;
import java.util.concurrent.CompletableFuture;

import org.eclipse.core.resources.IProject;
import org.eclipse.core.resources.ResourcesPlugin;
import org.eclipse.core.runtime.IStatus;
import org.eclipse.jface.dialogs.Dialog;
import org.eclipse.jface.dialogs.MessageDialog;
import org.eclipse.jface.dialogs.ProgressMonitorDialog;
import org.eclipse.jface.viewers.LabelProvider;
import org.eclipse.swt.SWT;
import org.eclipse.swt.SWTException;
import org.eclipse.swt.custom.StyledText;
import org.eclipse.swt.dnd.Clipboard;
import org.eclipse.swt.dnd.TextTransfer;
import org.eclipse.swt.dnd.Transfer;
import org.eclipse.swt.layout.GridData;
import org.eclipse.swt.layout.GridLayout;
import org.eclipse.swt.layout.RowData;
import org.eclipse.swt.layout.RowLayout;
import org.eclipse.swt.widgets.Button;
import org.eclipse.swt.widgets.Combo;
import org.eclipse.swt.widgets.Composite;
import org.eclipse.swt.widgets.Control;
import org.eclipse.swt.widgets.Display;
import org.eclipse.swt.widgets.Label;
import org.eclipse.swt.widgets.Menu;
import org.eclipse.swt.widgets.MenuItem;
import org.eclipse.swt.widgets.Shell;
import org.eclipse.swt.widgets.Table;
import org.eclipse.swt.widgets.TableColumn;
import org.eclipse.swt.widgets.TableItem;
import org.eclipse.swt.widgets.Text;
import org.eclipse.ui.PlatformUI;
import org.eclipse.ui.dialogs.ElementListSelectionDialog;
import org.eclipse.ui.dialogs.PreferencesUtil;
import org.eclipse.ui.part.ViewPart;

import com.sap.adt.destinations.ui.logon.AdtLogonServiceUIFactory;
import com.sap.adt.mcp.Activator;
import com.sap.adt.mcp.preferences.DesktopPermissionsDialog;
import com.sap.adt.mcp.preferences.LocalPolicyStore;
import com.sap.adt.mcp.preferences.PreferenceInitializer;
import com.sap.adt.mcp.server.ErrorDetail;
import com.sap.adt.mcp.server.ErrorDetailSource;
import com.sap.adt.mcp.server.LocalEndpoint;
import com.sap.adt.mcp.server.LocalEndpointConfig;
import com.sap.adt.mcp.server.LocalMcpServer;
import com.sap.adt.mcp.server.LocalModeController;
import com.sap.adt.mcp.server.LocalToken;
import com.sap.adt.mcp.server.PolicyDenials;
import com.sap.adt.mcp.server.SecureBlobStorage;
import com.sap.adt.mcp.server.ServerMode;
import com.sap.adt.mcp.sap.AdtCapabilities;
import com.sap.adt.mcp.sap.AdtProjectClient;
import com.sap.adt.mcp.server.LegacyCalls;
import com.sap.adt.mcp.server.RelayBridge;
import com.sap.adt.mcp.server.RelayEnrollment;
import com.sap.adt.mcp.server.RelayIdentity;
import com.sap.adt.mcp.server.RelayProfileStore;
import com.sap.adt.mcp.server.ToolExecutor;
import com.sap.adt.mcp.server.E2eServices;
import com.sap.adt.mcp.server.e2e.Pairing;
import com.sap.adt.mcp.server.e2e.PinStore;
import com.sap.adt.mcp.server.e2e.StreamRequests;
import com.sap.adt.mcp.tools.McpTool;
import com.sap.adt.mcp.tools.ToolRegistry;
import com.sap.adt.tools.core.project.AdtProjectServiceFactory;
import com.sap.adt.tools.core.project.IAbapProject;

/**
 * Manages workspace enrollment and the outbound relay connection, or, in Local mode, the local MCP endpoint for
 * Claude Code. The two modes are exclusive; the {@link LocalModeController} holds the switching rules.
 */
public class McpServerView extends ViewPart {
    public static final String ID = "com.sap.adt.mcp.server.view";

    private final RelayProfileStore profiles = new RelayProfileStore();
    private AdtProjectClient adtClient;
    private IProject selectedProject;
    private boolean selectingProject;
    private RelayBridge bridge;
    private Thread enrollmentWorker;
    private boolean connected;
    private long generation;
    private Label status;
    private Label policyLine;
    private final java.util.function.Consumer<String> denialListener = line -> {
        Display display = status == null || status.isDisposed() ? null : status.getDisplay();
        if (display == null || display.isDisposed()) return;
        try {
            display.asyncExec(() -> appendOutput(line + "\n"));
        } catch (SWTException e) {
            // The display is going away.
        }
    };
    private Button registerButton;
    private Button sapButton;
    private Button bridgeButton;
    private StyledText outputText;
    // Mode selector and Local mode (the local MCP endpoint).
    private LocalModeController modeController;
    /** ADT discovery of the selected project; read once per login, on the progress thread. */
    private AdtCapabilities capabilities = AdtCapabilities.none();
    private LocalToken localToken;
    private Display uiDisplay;
    private Combo modeCombo;
    private Composite actionsRow;
    private Composite localRow;
    private Button localStartButton;
    private Button localPermissionsButton;
    private Button showTokenButton;
    private Button copyTokenButton;
    private Button newTokenButton;
    /** The token requirement the controls were last set for; re-evaluated by the one-second timer. */
    private boolean tokenRequiredShown = true;
    private Text tokenText;
    private boolean tokenShown;
    /** Controls that belong to Relay mode only (pairing); their layout data is a GridData. */
    private final List<Control> relayOnly = new ArrayList<>();
    private ServerMode shownMode;
    private final Deque<String> callLog = new ArrayDeque<>();
    private static final int CALL_LOG_SIZE = 20;
    // Encrypted streams: pairing and paired desktops (created when the relay connection is built).
    private Pairing pairing;
    private Button pairButton;
    private Button copyLinkButton;
    private Text pairLinkText;
    private Label pairRemaining;
    private Table pairedTable;
    private Button removePairedButton;
    private Button desktopPermissionsButton;
    /** The preference page with the global settings (Preferences → MCP Relay). */
    private static final String PREFERENCE_PAGE = "com.sap.adt.mcp.preferences.root";
    private final Runnable pinListener = () -> {
        Display display = pairedTable == null || pairedTable.isDisposed() ? null : pairedTable.getDisplay();
        if (display == null || display.isDisposed()) return;
        try {
            display.asyncExec(this::refreshPaired);
        } catch (SWTException e) {
            // The display is going away.
        }
    };

    @Override
    public void createPartControl(Composite parent) {
        parent.setLayout(new GridLayout(1, false));
        status = new Label(parent, SWT.WRAP);
        status.setLayoutData(new GridData(SWT.FILL, SWT.CENTER, true, false));
        policyLine = new Label(parent, SWT.WRAP);
        policyLine.setLayoutData(new GridData(SWT.FILL, SWT.CENTER, true, false));
        PolicyDenials.addListener(denialListener);
        uiDisplay = parent.getDisplay();
        modeController = new LocalModeController(new ViewHost(), LocalPolicyStore.localSettings().mode(profiles.exists()));
        localToken = new LocalToken(new SecureBlobStorage("local-token"));
        Composite modeRow = new Composite(parent, SWT.NONE);
        modeRow.setLayout(new RowLayout(SWT.HORIZONTAL));
        modeRow.setLayoutData(new GridData(SWT.FILL, SWT.CENTER, true, false));
        new Label(modeRow, SWT.NONE).setText("Mode:");
        modeCombo = new Combo(modeRow, SWT.READ_ONLY);
        modeCombo.setItems("Relay", "Local");
        modeCombo.addListener(SWT.Selection, event -> selectMode());
        Composite actions = new Composite(parent, SWT.NONE);
        actionsRow = actions;
        actions.setLayout(new RowLayout(SWT.HORIZONTAL));
        actions.setLayoutData(new GridData(SWT.FILL, SWT.CENTER, true, false));
        registerButton = button(actions, "Register Eclipse", this::register);
        sapButton = button(actions, "Select ABAP Project", this::selectProject);
        bridgeButton = button(actions, "Connect Relay", this::toggleRelay);
        createLocalControls(parent);
        createPairingControls(parent);

        outputText =new StyledText(parent, SWT.BORDER | SWT.MULTI | SWT.V_SCROLL | SWT.H_SCROLL);
        outputText.setLayoutData(new GridData(SWT.FILL, SWT.FILL, true, true));
        outputText.setEditable(false);
        button(actions, "Clear", () -> outputText.setText(""));
        restoreSelectedProject();
        applyMode();
        updateControls();
        Activator.registerLocalEndpointStopper(() -> {
            if (modeController != null) modeController.stopLocal();
        });
        if (modeController.shouldAutoStart(LocalPolicyStore.localSettings().autoStart(),
                selectedProject != null && selectedProject.isAccessible())) {
            parent.getDisplay().asyncExec(() -> {
                if (!status.isDisposed()) startLocalFlow();
            });
        }
        parent.getDisplay().timerExec(1000, this::checkProjectConnection);
    }

    // ---- Local mode

    private void createLocalControls(Composite parent) {
        localRow = new Composite(parent, SWT.NONE);
        localRow.setLayout(new RowLayout(SWT.HORIZONTAL));
        localRow.setLayoutData(new GridData(SWT.FILL, SWT.CENTER, true, false));
        localStartButton = button(localRow, "Start Local Endpoint", this::toggleLocal);
        button(localRow, "Copy Claude Code command", this::copyClaudeCommand);
        showTokenButton = button(localRow, "Show token", this::toggleTokenVisible);
        copyTokenButton = button(localRow, "Copy token", this::copyToken);
        newTokenButton = button(localRow, "New token", this::newToken);
        localPermissionsButton = button(localRow, "Local Permissions...", this::editLocalPermissions);
        button(localRow, "Recent calls", this::showRecentCalls);
        tokenText = new Text(parent, SWT.BORDER | SWT.READ_ONLY | SWT.PASSWORD);
        tokenText.setLayoutData(new GridData(SWT.FILL, SWT.CENTER, true, false));
        tokenText.setVisible(false);
        ((GridData) tokenText.getLayoutData()).exclude = true;
    }

    /** Shows the controls of the active mode and hides the others. */
    private void applyMode() {
        boolean local = modeController.mode() == ServerMode.LOCAL;
        shownMode = local ? ServerMode.LOCAL : ServerMode.RELAY;
        modeCombo.select(local ? 1 : 0);
        for (Control control : relayOnly) show(control, !local);
        show(localRow, local);
        if (!local) hideToken();
        showInRow(registerButton, !local);
        showInRow(bridgeButton, !local);
        actionsRow.layout(true, true);
        status.getParent().layout(true, true);
    }

    private static void show(Control control, boolean visible) {
        control.setVisible(visible);
        ((GridData) control.getLayoutData()).exclude = !visible;
    }

    private static void showInRow(Control control, boolean visible) {
        RowData data = new RowData();
        data.exclude = !visible;
        control.setLayoutData(data);
        control.setVisible(visible);
    }

    /** The mode selector changed: stop the running side first, then show the other mode. */
    private void selectMode() {
        ServerMode target = modeCombo.getSelectionIndex() == 1 ? ServerMode.LOCAL : ServerMode.RELAY;
        LocalModeController.Result result = modeController.switchTo(target);
        if (!result.message().isEmpty()) appendOutput(result.message() + "\n");
        applyMode();
        updateControls();
    }

    private void toggleLocal() {
        if (modeController.running()) {
            modeController.stopLocal();
            retireClient();
            appendOutput("Local endpoint stopped.\n");
            updateControls();
            return;
        }
        startLocalFlow();
    }

    /** Logs the selected project on, then starts the endpoint. */
    private void startLocalFlow() {
        if (modeController.mode() != ServerMode.LOCAL || modeController.running()) return;
        if (!prepareProject(selectedProject)) return;
        // Read (or create) the token here, on the UI thread, so the server threads only use the cached value.
        // With the token switched off it is left untouched in secure storage.
        if (LocalPolicyStore.localRequireToken() && currentToken() == null) return;
        LocalModeController.Result result = modeController.startLocal();
        appendOutput(result.message() + "\n");
        updateControls();
    }

    private void copyClaudeCommand() {
        int port = modeController.running() ? modeController.port() : LocalPolicyStore.localSettings().port();
        if (!LocalPolicyStore.localRequireToken()) {
            copyToClipboard(LocalToken.claudeCodeCommand(port));
            appendOutput("Copied the Claude Code command to the clipboard. The token is switched off in Preferences, "
                    + "so the command has no header.\n");
            return;
        }
        String token = currentToken();
        if (token == null) return;
        copyToClipboard(LocalToken.claudeCodeCommand(port, token));
        appendOutput("Copied the Claude Code command to the clipboard. It contains the token: paste it into a terminal "
                + "and do not share it.\n");
    }

    private void copyToken() {
        if (!LocalPolicyStore.localRequireToken()) return;
        String token = currentToken();
        if (token == null) return;
        copyToClipboard(token);
        appendOutput("Copied the token to the clipboard.\n");
    }

    private void copyToClipboard(String text) {
        Clipboard clipboard = new Clipboard(status.getDisplay());
        try {
            clipboard.setContents(new Object[] {text}, new Transfer[] {TextTransfer.getInstance()});
        } finally {
            clipboard.dispose();
        }
    }

    /** The token, or null (with a message) when secure storage fails. The token is never written to the output. */
    private String currentToken() {
        try {
            return localToken.current();
        } catch (IOException | RuntimeException e) {
            appendOutput("Could not read or create the token. Check Eclipse secure storage.\n");
            return null;
        }
    }

    private void toggleTokenVisible() {
        if (tokenShown || !LocalPolicyStore.localRequireToken()) {
            hideToken();
        } else {
            String token = currentToken();
            if (token == null) return;
            tokenShown = true;
            tokenText.setText(token);
            tokenText.setEchoChar((char) 0);
            show(tokenText, true);
            showTokenButton.setText("Hide token");
        }
        status.getParent().layout(true, true);
    }

    /** Masks the token again and removes it from the field. */
    private void hideToken() {
        tokenShown = false;
        if (tokenText == null || tokenText.isDisposed()) return;
        tokenText.setText("");
        tokenText.setEchoChar('*');
        show(tokenText, false);
        showTokenButton.setText("Show token");
        status.getParent().layout(true, true);
    }

    private void newToken() {
        if (!LocalPolicyStore.localRequireToken()) return;
        if (!MessageDialog.openConfirm(getSite().getShell(), "New Token",
                "Create a new token? The old token stops working at once, so Claude Code must be set up again "
                        + "with the new command.")) return;
        try {
            String token = localToken.rotate();
            if (tokenShown) tokenText.setText(token);
            appendOutput("New token created. The old token no longer works. Copy the Claude Code command again.\n");
        } catch (IOException | RuntimeException e) {
            appendOutput("Could not store a new token. Check Eclipse secure storage; the old token stays valid.\n");
        }
    }

    private void editLocalPermissions() {
        if (DesktopPermissionsDialog.editLocalEndpoint(getSite().getShell())) {
            appendOutput("Saved the permissions of the local endpoint. They apply to its next call.\n");
        }
        refreshPolicyLine();
    }

    /** Called from a server thread: records tool, result class and duration, never arguments or results. */
    private void recordCall(String tool, String resultClass, long millis) {
        String line = "Call " + tool + ": " + resultClass + " (" + millis + " ms)";
        Display display = uiDisplay;
        if (display == null || display.isDisposed()) return;
        try {
            display.asyncExec(() -> {
                if (status.isDisposed()) return;
                callLog.addLast(line);
                while (callLog.size() > CALL_LOG_SIZE) callLog.removeFirst();
                appendOutput(line + "\n");
            });
        } catch (SWTException e) {
            // The display is going away.
        }
    }

    private void showRecentCalls() {
        appendOutput(callLog.isEmpty() ? "No calls yet.\n"
                : "Last " + callLog.size() + " calls:\n" + String.join("\n", callLog) + "\n");
    }

    /** What the mode controller needs from this view. */
    private final class ViewHost implements LocalModeController.Host {
        @Override
        public boolean localAllowed() {
            return LocalPolicyStore.localAllowed();
        }

        @Override
        public int port() {
            return LocalPolicyStore.localSettings().port();
        }

        @Override
        public boolean projectReady() {
            return selectedProject != null && selectedProject.isAccessible() && adtClient != null
                    && adtClient.isLoggedIn();
        }

        @Override
        public void stopRelay() {
            disconnectRelay();
        }

        @Override
        public void retireClient() {
            McpServerView.this.retireClient();
        }

        @Override
        public LocalEndpoint newEndpoint(int port) {
            ToolExecutor executor = new ToolExecutor(sapTools(), adtClient);
            String version = Activator.getDefault().getBundle().getVersion().toString();
            return LocalMcpServer.create(new LocalEndpointConfig(port, localToken::currentOrNull,
                    LocalPolicyStore::localRequireToken, executor,
                    LocalPolicyStore::effectiveLocal, () -> ErrorDetailSource.effective(ErrorDetail.LOCAL_DEFAULT),
                    () -> System.nanoTime() / 1_000_000, version, McpServerView.this::recordCall,
                    LocalEndpointConfig.DEFAULT_DEADLINE));
        }

        @Override
        public void persistMode(ServerMode mode) {
            try {
                LocalPolicyStore.localSettings().saveMode(mode);
            } catch (IllegalStateException e) {
                // The mode is not remembered; it still applies for this session.
            }
        }
    }

    private void createPairingControls(Composite parent) {
        Composite pairActions = new Composite(parent, SWT.NONE);
        pairActions.setLayout(new RowLayout(SWT.HORIZONTAL));
        pairActions.setLayoutData(new GridData(SWT.FILL, SWT.CENTER, true, false));
        relayOnly.add(pairActions);
        pairButton = button(pairActions, "Pair Desktop", this::pairDesktop);
        copyLinkButton = button(pairActions, "Copy", this::copyPairingLink);
        pairRemaining = new Label(pairActions, SWT.NONE);
        pairLinkText = new Text(parent, SWT.BORDER | SWT.READ_ONLY | SWT.WRAP);
        GridData linkData = new GridData(SWT.FILL, SWT.CENTER, true, false);
        linkData.heightHint = 40;
        pairLinkText.setLayoutData(linkData);
        showPairing(null);

        Label pairedLabel = new Label(parent, SWT.WRAP);
        pairedLabel.setText("Paired desktops. Right-click a desktop for its permissions; they apply on top of the "
                + "global settings in Preferences → MCP Relay.");
        pairedLabel.setLayoutData(new GridData(SWT.FILL, SWT.CENTER, true, false));
        relayOnly.add(pairedLabel);
        pairedTable = new Table(parent, SWT.BORDER | SWT.FULL_SELECTION | SWT.V_SCROLL);
        pairedTable.setHeaderVisible(true);
        GridData tableData = new GridData(SWT.FILL, SWT.CENTER, true, false);
        tableData.heightHint = 70;
        pairedTable.setLayoutData(tableData);
        relayOnly.add(pairedTable);
        String[] titles = {"Desktop", "Key", "Permissions", "Paired since"};
        int[] widths = {160, 150, 180, 180};
        for (int i = 0; i < titles.length; i++) {
            TableColumn column = new TableColumn(pairedTable, SWT.NONE);
            column.setText(titles[i]);
            column.setWidth(widths[i]);
        }
        Composite pairedActions = new Composite(parent, SWT.NONE);
        pairedActions.setLayout(new RowLayout(SWT.HORIZONTAL));
        pairedActions.setLayoutData(new GridData(SWT.FILL, SWT.CENTER, true, false));
        relayOnly.add(pairedActions);
        desktopPermissionsButton = button(pairedActions, "Permissions...", this::editDesktopPermissions);
        removePairedButton = button(pairedActions, "Remove...", this::removePaired);
        button(pairedActions, "Global Permissions...", this::openGlobalSettings);
        pairedTable.addListener(SWT.Selection, event -> updatePairedActions());
        // Double-click (or Enter) opens the permissions of the desktop.
        pairedTable.addListener(SWT.DefaultSelection, event -> editDesktopPermissions());
        pairedTable.setMenu(pairedMenu());
        E2eServices.pinStore().addListener(pinListener);
        refreshPaired();
    }

    /** The context menu of a paired desktop. */
    private Menu pairedMenu() {
        Menu menu = new Menu(pairedTable);
        MenuItem permissions = new MenuItem(menu, SWT.PUSH);
        permissions.setText("Permissions...");
        permissions.addListener(SWT.Selection, event -> editDesktopPermissions());
        menu.setDefaultItem(permissions);
        MenuItem remove = new MenuItem(menu, SWT.PUSH);
        remove.setText("Remove...");
        remove.addListener(SWT.Selection, event -> removePaired());
        new MenuItem(menu, SWT.SEPARATOR);
        MenuItem global = new MenuItem(menu, SWT.PUSH);
        global.setText("Global Permissions...");
        global.addListener(SWT.Selection, event -> openGlobalSettings());
        menu.addListener(SWT.Show, event -> {
            boolean one = pairedTable.getSelectionCount() == 1;
            permissions.setEnabled(one);
            remove.setEnabled(one);
        });
        return menu;
    }

    private void updatePairedActions() {
        boolean one = pairedTable.getSelectionCount() == 1;
        removePairedButton.setEnabled(one);
        desktopPermissionsButton.setEnabled(one);
    }

    private void editDesktopPermissions() {
        if (pairedTable.getSelectionCount() != 1) return;
        TableItem item = pairedTable.getSelection()[0];
        String fingerprint = (String) item.getData();
        if (DesktopPermissionsDialog.edit(getSite().getShell(), fingerprint, item.getText(0), item.getText(1))) {
            item.setText(2, DesktopPermissionsDialog.summary(fingerprint));
            appendOutput("Saved the permissions of " + item.getText(0) + ". They apply to its next call.\n");
        }
    }

    private void openGlobalSettings() {
        PreferencesUtil.createPreferenceDialogOn(getSite().getShell(), PREFERENCE_PAGE,
                new String[] {PREFERENCE_PAGE}, null).open();
        refreshPolicyLine();
        refreshPaired();
    }

    private void refreshPaired() {
        if (pairedTable == null || pairedTable.isDisposed()) return;
        pairedTable.removeAll();
        for (PinStore.Pin pin : E2eServices.pinStore().list()) {
            TableItem item = new TableItem(pairedTable, SWT.NONE);
            item.setData(pin.keyFingerprint());
            item.setText(0, pin.label());
            item.setText(1, Pairing.shortFingerprint(pin.keyFingerprint()));
            item.setText(2, DesktopPermissionsDialog.summary(pin.keyFingerprint()));
            item.setText(3, String.valueOf(pin.pairedAt()));
        }
        updatePairedActions();
    }

    private void removePaired() {
        if (pairedTable.getSelectionCount() != 1) return;
        TableItem item = pairedTable.getSelection()[0];
        String fingerprint = (String) item.getData();
        String label = item.getText(0);
        if (!MessageDialog.openConfirm(getSite().getShell(), "Remove Paired Desktop",
                "Remove " + label + "? It must be paired again before it can use this Eclipse.")) return;
        E2eServices.pinStore().remove(fingerprint);
        LocalPolicyStore.forgetDesktop(fingerprint);
        appendOutput("Removed paired desktop " + label + ".\n");
    }

    private void pairDesktop() {
        if (pairing == null || !connected) return;
        try {
            String link = pairing.mint();
            showPairing(link);
            appendOutput("Pairing link created. Copy it on this machine and paste it into the desktop client. "
                    + "It works once and expires in " + Pairing.LIFETIME.toMinutes() + " minutes.\n");
        } catch (IllegalStateException e) {
            appendOutput("Could not create a pairing link.\n");
        }
    }

    private void copyPairingLink() {
        String link = pairLinkText.getText();
        if (link.isEmpty()) return;
        Clipboard clipboard = new Clipboard(pairLinkText.getDisplay());
        try {
            clipboard.setContents(new Object[] {link}, new Transfer[] {TextTransfer.getInstance()});
        } finally {
            clipboard.dispose();
        }
    }

    /** Shows the link, or clears the area when {@code link} is null. */
    private void showPairing(String link) {
        pairLinkText.setText(link == null ? "" : link);
        boolean has = link != null;
        pairLinkText.setVisible(has);
        ((GridData) pairLinkText.getLayoutData()).exclude = !has;
        copyLinkButton.setEnabled(has);
        pairRemaining.setText("");
        pairRemaining.getParent().getParent().layout(true, true);
    }

    /** Called every second: shows the remaining lifetime and clears the link once it is used or expired. */
    private void refreshPairingLine() {
        if (pairLinkText == null || pairLinkText.isDisposed()) return;
        boolean shown = !pairLinkText.getText().isEmpty();
        Instant expires = pairing == null ? null : pairing.expiresAt();
        if (expires == null) {
            if (shown) showPairing(null);
            return;
        }
        long seconds = Math.max(0, Duration.between(Instant.now(), expires).getSeconds());
        pairRemaining.setText("Link valid for " + seconds / 60 + ":" + String.format("%02d", seconds % 60));
        pairRemaining.getParent().layout(true, true);
    }

    /** The non-blocking "Pair <label>?" dialog (D12). Called from a transport thread. */
    private CompletableFuture<Boolean> confirmPairing(String relayLabel, String shortFingerprint) {
        CompletableFuture<Boolean> answer = new CompletableFuture<>();
        Display display = pairedTable == null || pairedTable.isDisposed() ? null : pairedTable.getDisplay();
        if (display == null || display.isDisposed()) {
            answer.complete(false);
            return answer;
        }
        try {
            display.asyncExec(() -> {
                Shell parent = display.getActiveShell();
                MessageDialog dialog = new MessageDialog(parent, "Pair Desktop", null,
                        "Pair " + relayLabel + "?\n\nThe label comes from the relay and is not verified.\n"
                                + "Desktop key: " + shortFingerprint + "\n\nCompare this key with the one the "
                                + "desktop client printed. Pairing lets that desktop use this Eclipse's SAP session.",
                        MessageDialog.QUESTION, new String[] {"Pair", "Refuse"}, 1) {
                    @Override
                    protected void buttonPressed(int buttonId) {
                        answer.complete(buttonId == 0);
                        super.buttonPressed(buttonId);
                    }

                    @Override
                    public boolean close() {
                        answer.complete(false);
                        return super.close();
                    }
                };
                dialog.setBlockOnOpen(false);
                dialog.open();
                // Pairing cancels the answer when the user takes too long; close the dialog then.
                answer.whenComplete((value, error) -> {
                    if (!display.isDisposed()) {
                        display.asyncExec(() -> {
                            if (dialog.getShell() != null && !dialog.getShell().isDisposed()) dialog.close();
                        });
                    }
                });
            });
        } catch (SWTException e) {
            answer.complete(false);
        }
        return answer;
    }

    /** Builds the encrypted-stream handler for this connection and hands it to the transport. */
    private void installStreams(RelayIdentity identity) throws GeneralSecurityException, IOException {
        ToolExecutor executor = new ToolExecutor(sapTools(), adtClient);
        Pairing created = new Pairing(identity.relayFingerprint(), identity.label(),
                E2eServices.innerKeys()::fingerprintBytes, E2eServices.pinStore()::add, this::confirmPairing,
                PolicyDenials::report);
        String version = Activator.getDefault().getBundle().getVersion().toString();
        pairing = created;
        E2eServices.setHandler(new StreamRequests(executor, created, LocalPolicyStore::effectiveFor, version));
        E2eServices.setPairingGate(created);
    }

    private void uninstallStreams() {
        E2eServices.setHandler(null);
        E2eServices.setPairingGate(() -> false);
        if (pairing != null) pairing.cancel();
        pairing = null;
        if (pairLinkText != null && !pairLinkText.isDisposed()) showPairing(null);
    }

    private static Button button(Composite parent, String text, Runnable action) {
        Button button = new Button(parent, SWT.PUSH);
        button.setText(text);
        button.addListener(SWT.Selection, event -> action.run());
        return button;
    }

    private void updateControls() {
        boolean registering = enrollmentWorker != null;
        boolean enrolled = profiles.exists();
        boolean hasProject = selectedProject != null && selectedProject.isAccessible();
        registerButton.setText(registering ? "Cancel Registration" : enrolled ? "Register Again" : "Register Eclipse");
        registerButton.setEnabled(bridge == null && !selectingProject);
        sapButton.setEnabled(bridge == null && !registering && !selectingProject && !modeController.running());
        bridgeButton.setText(bridge == null ? "Connect Relay" : connected ? "Disconnect Relay" : "Cancel Connection");
        bridgeButton.setEnabled(!selectingProject && (bridge != null || hasProject && enrolled && !registering));
        String relayStatus = registering ? "Waiting for registration" : !enrolled ? "Registration required"
                : connected ? "Relay connected" : bridge != null ? "Relay connecting" : "Relay disconnected";
        String projectStatus = selectingProject ? "Opening ADT project" : !hasProject ? "Select an ABAP project"
                : "ABAP project " + selectedProject.getName();
        if (!selectingProject && adtClient != null) projectStatus += " · " + adtClient.getUsername();
        if (modeController.mode() == ServerMode.LOCAL) {
            boolean running = modeController.running();
            String user = adtClient == null ? "?" : adtClient.getUsername();
            boolean tokenRequired = LocalPolicyStore.localRequireToken();
            tokenRequiredShown = tokenRequired;
            status.setText(running ? "Listening on http://127.0.0.1:" + modeController.port() + "/mcp"
                    + (tokenRequired ? "" : " · no token") + " · SAP user " + user
                    : projectStatus + " | Local endpoint stopped" + (tokenRequired ? "" : " | no token"));
            showTokenButton.setEnabled(tokenRequired);
            copyTokenButton.setEnabled(tokenRequired);
            newTokenButton.setEnabled(tokenRequired);
            if (!tokenRequired) hideToken();
            localStartButton.setText(running ? "Stop Local Endpoint" : "Start Local Endpoint");
            localStartButton.setEnabled(!selectingProject && (running || hasProject));
            localPermissionsButton.setEnabled(!LocalPolicyStore.locked());
        } else {
            status.setText(projectStatus + " | " + relayStatus);
        }
        pairButton.setEnabled(connected && pairing != null);
        refreshPolicyLine();
        status.getParent().layout(true, true);
    }

    private void refreshPolicyLine() {
        String text = modeController != null && modeController.mode() == ServerMode.LOCAL
                ? DesktopPermissionsDialog.localSummary() + " | " + LocalPolicyStore.errorDetailSummary()
                : LocalPolicyStore.load().summary() + " | Unencrypted relay calls: "
                        + (LocalPolicyStore.allowUnencrypted() ? "allowed" : "blocked") + " | "
                        + LocalPolicyStore.errorDetailSummary();
        if (!text.equals(policyLine.getText())) {
            policyLine.setText(text);
            policyLine.getParent().layout(true, true);
        }
    }

    private void register() {
        if (enrollmentWorker != null) {
            cancelRegistration();
            appendOutput("Registration canceled.\n");
            updateControls();
            return;
        }
        RelayRegistrationDialog dialog = new RelayRegistrationDialog(getSite().getShell());
        if (dialog.open() != Dialog.OK) return;
        RelayEnrollment enrollment = dialog.enrollment();
        if (profiles.exists() && !MessageDialog.openConfirm(getSite().getShell(), "Replace Registration",
                "Replace this workspace’s relay identity after the new registration succeeds?")) return;

        long attempt = ++generation;
        Display display = registerButton.getDisplay();
        appendOutput("Registering this Eclipse with the relay.\n");
        enrollmentWorker = new Thread(() -> {
            try {
                RelayIdentity identity = enrollment.enroll();
                post(display, attempt, () -> {
                    try {
                        profiles.save(identity);
                        appendOutput("Eclipse registration saved.\n");
                    } catch (Exception e) {
                        appendOutput("Could not save the identity. Check Eclipse secure storage and workspace access.\n");
                    } finally {
                        enrollmentWorker = null;
                    }
                });
            } catch (RelayEnrollment.Failure e) {
                post(display, attempt, () -> {
                    enrollmentWorker = null;
                    appendOutput(e.getMessage() + "\n");
                });
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }, "SAP ADT relay registration");
        enrollmentWorker.setDaemon(true);
        enrollmentWorker.start();
        updateControls();
    }

    private void cancelRegistration() {
        ++generation;
        if (enrollmentWorker != null) {
            enrollmentWorker.interrupt();
            enrollmentWorker = null;
        }
    }

    private void restoreSelectedProject() {
        String name = Activator.getDefault().getPreferenceStore().getString(PreferenceInitializer.PREF_LAST_PROJECT);
        if (name.isEmpty()) return;
        for (IProject project : ResourcesPlugin.getWorkspace().getRoot().getProjects()) {
            if (project.getName().equals(name) && project.isAccessible()
                    && project.getAdapter(IAbapProject.class) != null) {
                selectedProject = project;
                return;
            }
        }
    }

    private void selectProject() {
        if (bridge != null || selectingProject || modeController.running()) return;
        ElementListSelectionDialog dialog = new ElementListSelectionDialog(getSite().getShell(), new LabelProvider() {
            @Override
            public String getText(Object element) {
                return ((IProject) element).getName();
            }
        });
        dialog.setTitle("Select ABAP Project");
        dialog.setMessage("Select an existing ABAP project. ADT will open its standard logon dialog if needed.");
        dialog.setEmptyListMessage("No ABAP projects are available. Open an ABAP project in Project Explorer first.");
        dialog.setMultipleSelection(false);
        dialog.setElements(AdtProjectServiceFactory.createProjectService().getAvailableAbapProjects());
        if (selectedProject != null) dialog.setInitialSelections(new Object[] { selectedProject });
        if (dialog.open() == Dialog.OK && !status.isDisposed()) {
            prepareProject((IProject) dialog.getFirstResult());
        }
    }

    private boolean prepareProject(IProject project) {
        if (status.isDisposed()) return false;
        if (project == null || !project.isAccessible()) {
            appendOutput("Select an open ABAP project from this Eclipse workspace.\n");
            return false;
        }
        if (project.equals(selectedProject) && adtClient != null && adtClient.isLoggedIn()) return true;
        IAbapProject abapProject = project.getAdapter(IAbapProject.class);
        if (abapProject == null) {
            appendOutput("The selected project is not an ABAP project.\n");
            return false;
        }
        long attempt = ++generation;
        selectingProject = true;
        updateControls();
        try {
            IStatus logon = AdtLogonServiceUIFactory.createLogonServiceUI().ensureLoggedOn(
                    abapProject.getDestinationData(), PlatformUI.getWorkbench().getProgressService());
            if (!logon.isOK()) {
                appendOutput(logon.matches(IStatus.CANCEL) ? "ADT logon canceled.\n"
                        : "ADT could not authenticate the selected project. Check its connection in Project Explorer.\n");
                return false;
            }
            if (status.isDisposed() || generation != attempt) return false;
            AdtProjectClient candidate = new AdtProjectClient(project);
            AdtCapabilities[] discovered = {AdtCapabilities.none()};
            boolean installed = false;
            try {
                new ProgressMonitorDialog(getSite().getShell()).run(true, true, monitor -> {
                    monitor.beginTask("Opening the selected ADT project", 1);
                    try {
                        if (monitor.isCanceled()) throw new InterruptedException();
                        candidate.login(monitor);
                        if (monitor.isCanceled()) throw new InterruptedException();
                        // Only tools added after phase 3 depend on discovery; skip the request until one exists.
                        if (ToolRegistry.needsDiscovery()) discovered[0] = AdtCapabilities.discover(candidate);
                        if (monitor.isCanceled()) throw new InterruptedException();
                    } catch (InterruptedException e) {
                        throw e;
                    } catch (Exception e) {
                        throw new InvocationTargetException(e);
                    } finally {
                        monitor.done();
                    }
                });
                if (status.isDisposed() || generation != attempt) return false;
                retireClient();
                adtClient = candidate;
                capabilities = discovered[0];
                selectedProject = project;
                installed = true;
                Activator.getDefault().getPreferenceStore().setValue(PreferenceInitializer.PREF_LAST_PROJECT, project.getName());
                appendOutput("Selected ABAP project " + project.getName() + " for user " + candidate.getUsername() + ".\n");
                return true;
            } finally {
                if (!installed) candidate.logout();
            }
        } catch (InterruptedException e) {
            appendOutput("Opening the ADT project was canceled.\n");
            return false;
        } catch (Exception e) {
            appendOutput("Could not open the selected ADT project. Check its connection and login in Project Explorer.\n");
            return false;
        } finally {
            selectingProject = false;
            if (!status.isDisposed()) updateControls();
        }
    }

    private void retireClient() {
        if (adtClient != null) {
            adtClient.logout();
            adtClient = null;
            capabilities = AdtCapabilities.none();
        }
    }

    private void checkProjectConnection() {
        if (status.isDisposed()) return;
        refreshPolicyLine();
        refreshPairingLine();
        if (modeController.mode() == ServerMode.LOCAL && LocalPolicyStore.localRequireToken() != tokenRequiredShown) {
            // local.requireToken changed in Preferences (or by the administrator): the endpoint reads it per request.
            updateControls();
            if (tokenRequiredShown && modeController.running()) currentToken();
        }
        if (modeController.mode() != shownMode) {
            // local.allowed was turned off while Local mode was active: the endpoint is already stopped.
            applyMode();
            appendOutput("Local mode is disabled by your administrator. Switched to Relay mode.\n");
            updateControls();
        }
        if (!selectingProject && projectConnectionChanged()) {
            String localLine = modeController.projectCheck(true);
            disconnectRelay();
            appendOutput(localLine != null ? localLine + " Select the ABAP project again.\n"
                    : "The selected ADT project was closed or its login changed. Select the ABAP project again.\n");
            updateControls();
        }
        status.getDisplay().timerExec(1000, this::checkProjectConnection);
    }

    private boolean projectConnectionChanged() {
        return selectedProject != null && !selectedProject.isAccessible()
                || adtClient != null && !adtClient.isLoggedIn();
    }

    private List<McpTool> sapTools() {
        return ToolRegistry.forProject(adtClient, capabilities);
    }

    private void toggleRelay() {
        if (bridge != null) {
            disconnectRelay();
            updateControls();
            return;
        }
        if (!prepareProject(selectedProject)) return;
        RelayIdentity identity;
        try {
            identity = profiles.load();
        } catch (Exception e) {
            appendOutput("Could not unlock a valid relay identity. Check secure storage or register again.\n");
            return;
        }
        long attempt = ++generation;
        Display display = bridgeButton.getDisplay();
        bridge = new RelayBridge(identity, sapTools(), adtClient, message -> post(display, attempt, () -> {
            disconnectRelay();
            appendOutput(message + "\n");
        }));
        // Legacy calls refused by this Eclipse's encryption setting are logged with the layer that refused them.
        LegacyCalls.onRefusal(line -> {
            if (!display.isDisposed()) display.asyncExec(() -> {
                if (!status.isDisposed()) appendOutput(line + "\n");
            });
        });
        try {
            installStreams(identity);
        } catch (GeneralSecurityException | IOException | RuntimeException e) {
            // The legacy path still works; only encrypted streams and pairing are unavailable.
            uninstallStreams();
            appendOutput("Encrypted streams are not available: could not prepare this Eclipse's keys.\n");
        }
        updateControls();
        try {
            bridge.connect().whenComplete((unused, error) -> post(display, attempt, () -> {
                if (error == null) {
                    connected = true;
                    appendOutput("Connected to the relay. SAP tools are available.\n");
                } else {
                    relayConnectionFailed(error);
                }
            }));
        } catch (RuntimeException e) {
            relayConnectionFailed(e);
            updateControls();
        }
    }

    private void relayConnectionFailed(Throwable error) {
        disconnectRelay();
        Throwable cause = error instanceof CompletionException ? error.getCause() : error;
        String message = cause instanceof RelayBridge.ConnectionFailure
                ? cause.getMessage() : "Could not start the relay connection.";
        appendOutput(message + "\n");
    }

    private void post(Display display, long attempt, Runnable action) {
        try {
            display.asyncExec(() -> {
                if (!status.isDisposed() && generation == attempt) {
                    action.run();
                    if (!status.isDisposed()) updateControls();
                }
            });
        } catch (SWTException e) {
            if (e.code != SWT.ERROR_DEVICE_DISPOSED) throw e;
        }
    }

    private void disconnectRelay() {
        connected = false;
        boolean projectChanged = projectConnectionChanged();
        if (bridge != null) {
            ++generation;
            bridge.close();
            bridge = null;
        }
        uninstallStreams();
        retireClient();
        if (projectChanged) {
            selectedProject = null;
            Activator.getDefault().getPreferenceStore().setToDefault(PreferenceInitializer.PREF_LAST_PROJECT);
        }
    }

    private void appendOutput(String text) {
        if (outputText != null && !outputText.isDisposed()) {
            outputText.append(text);
            outputText.setTopIndex(outputText.getLineCount() - 1);
        }
    }

    @Override
    public void setFocus() {
        if (outputText != null && !outputText.isDisposed()) {
            outputText.setFocus();
        }
    }

    @Override
    public void dispose() {
        PolicyDenials.removeListener(denialListener);
        LegacyCalls.onRefusal(null);
        E2eServices.pinStore().removeListener(pinListener);
        cancelRegistration();
        Activator.registerLocalEndpointStopper(null);
        modeController.stopLocal();
        disconnectRelay();
        super.dispose();
    }

}
