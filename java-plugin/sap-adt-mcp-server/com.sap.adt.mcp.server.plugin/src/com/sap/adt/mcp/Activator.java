package com.sap.adt.mcp;

import org.eclipse.jface.resource.ImageDescriptor;
import org.eclipse.ui.plugin.AbstractUIPlugin;
import org.osgi.framework.BundleContext;

import com.sap.adt.mcp.preferences.LocalPolicyStore;
import com.sap.adt.mcp.server.ErrorDetailSource;
import com.sap.adt.mcp.server.LegacyCalls;
import com.sap.adt.mcp.server.LocalPolicySource;
import com.sap.adt.mcp.server.E2eServices;
import com.sap.adt.mcp.server.SecureBlobStorage;

/**
 * The activator class controls the plug-in life cycle.
 */
public class Activator extends AbstractUIPlugin {

    public static final String PLUGIN_ID = "com.sap.adt.mcp.server.plugin";

    private static Activator plugin;
    /** Stops the local MCP endpoint; the SAP ADT Relay view registers it while it exists. */
    private static volatile Runnable localEndpointStopper;

    public Activator() {
    }

    @Override
    public void start(BundleContext context) throws Exception {
        super.start(context);
        plugin = this;
        // The relay bridge reads the local permissions through this indirection on every call.
        LocalPolicySource.install(LocalPolicyStore::load);
        LegacyCalls.install(LocalPolicyStore::allowUnencrypted);
        // Every call path reads its errors.detail level through this indirection (the path passes its own default).
        ErrorDetailSource.install(LocalPolicyStore::errorDetail);
        ErrorDetailSource.installUnencrypted(LocalPolicyStore::unencryptedErrorDetail);
        // E2eServices has no Eclipse types: the secure storage for the inner key and the pin list comes from here.
        E2eServices.useStorage(SecureBlobStorage::new);
        // The inner key and the pin store exist from start-up, so the paired-desktops lists and the permissions
        // page can read them. The stream handler and the pairing gate need a connected SAP session and relay
        // identity, so the MCP view registers them with E2eServices when it connects.
        try {
            E2eServices.innerKeys();
            E2eServices.pinStore();
        } catch (RuntimeException e) {
            getLog().log(new org.eclipse.core.runtime.Status(org.eclipse.core.runtime.IStatus.WARNING, PLUGIN_ID,
                    "Encrypted relay streams are unavailable: the inner key or pin store could not be opened."));
        }
    }

    @Override
    public void stop(BundleContext context) throws Exception {
        Runnable stopper = localEndpointStopper;
        localEndpointStopper = null;
        if (stopper != null) {
            try {
                stopper.run();
            } catch (RuntimeException e) {
                // The bundle is stopping; the endpoint's sockets close with the process anyway.
            }
        }
        plugin = null;
        super.stop(context);
    }

    /** The view registers how to stop the local endpoint (null to forget it), so a bundle stop closes the port. */
    public static void registerLocalEndpointStopper(Runnable stopper) {
        localEndpointStopper = stopper;
    }

    public static Activator getDefault() {
        return plugin;
    }

    public static ImageDescriptor getImageDescriptor(String path) {
        return imageDescriptorFromPlugin(PLUGIN_ID, path);
    }
}
