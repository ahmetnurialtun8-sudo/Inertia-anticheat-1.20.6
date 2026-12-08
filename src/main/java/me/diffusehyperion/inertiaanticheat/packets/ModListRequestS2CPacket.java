package me.diffusehyperion.inertiaanticheat.packets;

import me.diffusehyperion.inertiaanticheat.InertiaAntiCheat;
import me.diffusehyperion.inertiaanticheat.InertiaAntiCheatConstants;
import net.fabricmc.fabric.api.client.networking.v1.ClientPlayNetworking;
import net.fabricmc.fabric.api.networking.v1.PacketByteBufs;
import net.fabricmc.loader.api.FabricLoader;
import net.fabricmc.loader.api.ModContainer;
import net.minecraft.network.PacketByteBuf;
import net.minecraft.network.codec.PacketCodec;
import net.minecraft.network.packet.CustomPayload;

import java.security.KeyFactory;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

import static me.diffusehyperion.inertiaanticheat.InertiaAntiCheat.debugInfo;
import static me.diffusehyperion.inertiaanticheat.client.InertiaAntiCheatClient.clientE2EESecretKey;

public class ModListRequestS2CPacket implements CustomPayload {

    public static final Id<ModListRequestS2CPacket> ID = new CustomPayload.Id<>(InertiaAntiCheatConstants.REQUEST_PACKET_ID);
    public static final PacketCodec<PacketByteBuf, ModListRequestS2CPacket> CODEC =
            PacketCodec.of(ModListRequestS2CPacket::write, ModListRequestS2CPacket::new);

    private final byte[] publicKeyBytes; // empty if e2ee is not enabled on the server

    public ModListRequestS2CPacket() {
        this.publicKeyBytes = new byte[0];
    }

    public ModListRequestS2CPacket(PublicKey publicKey) {
        this.publicKeyBytes = publicKey.getEncoded();
    }

    private ModListRequestS2CPacket(PacketByteBuf packetByteBuf) {
        byte[] rawPublicKeyBytes = new byte[packetByteBuf.readableBytes()];
        packetByteBuf.readBytes(rawPublicKeyBytes);
        this.publicKeyBytes = rawPublicKeyBytes;
    }

    public void write(PacketByteBuf packetByteBuf) {
        packetByteBuf.writeBytes(this.publicKeyBytes);
    }

    @Override
    public Id<? extends CustomPayload> getId() {
        return ID;
    }

    public static void onReceive(ModListRequestS2CPacket packet, ClientPlayNetworking.Context context) {
        debugInfo("Received modlist request from server!");
        List<String> modNameList = new ArrayList<>();
        for (ModContainer container : FabricLoader.getInstance().getAllMods()) {
            modNameList.add(container.getMetadata().getName());
        }

        PacketByteBuf responseBuf;
        if (packet.publicKeyBytes.length <= 0) {
            debugInfo("Server is not using E2EE, sending modlist in plaintext.");
            responseBuf = PacketByteBufs.create();
            responseBuf.writeString(modNameList.toString());
        } else {
            if (Objects.isNull(clientE2EESecretKey)) {
                responseBuf = PacketByteBufs.empty();
            } else {
                debugInfo("Server is using E2EE, sending modlist encrypted.");
                responseBuf = PacketByteBufs.create();

                X509EncodedKeySpec publicKeySpec = new X509EncodedKeySpec(packet.publicKeyBytes);
                try {
                    KeyFactory factory = KeyFactory.getInstance("RSA");
                    PublicKey publicKey = factory.generatePublic(publicKeySpec);

                    byte[] encryptedModList = InertiaAntiCheat.encryptBytes(modNameList.toString().getBytes(), clientE2EESecretKey);
                    byte[] encryptedSecretKey = InertiaAntiCheat.encryptBytes(clientE2EESecretKey.getEncoded(), publicKey);
                    responseBuf.writeInt(encryptedModList.length);
                    responseBuf.writeBytes(encryptedModList);
                    responseBuf.writeBytes(encryptedSecretKey);
                } catch (NoSuchAlgorithmException | InvalidKeySpecException e) {
                    throw new RuntimeException(e);
                }
            }
        }
        context.responseSender().sendPacket(new ModListResponseC2SPacket(responseBuf));
        debugInfo("Sent modlist.");
    }
}
