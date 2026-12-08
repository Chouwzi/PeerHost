package io.peerhost.standby;

import org.bukkit.Location;
import org.bukkit.World;
import org.bukkit.block.Biome;
import org.bukkit.generator.BiomeProvider;
import org.bukkit.generator.ChunkGenerator;
import org.bukkit.generator.WorldInfo;

import java.util.List;
import java.util.Random;

/**
 * Minimal empty void {@link ChunkGenerator} for the primary dummy standby world.
 *
 * <p>Skips terrain noise, surface, caves, decorations, mobs, and structures so an idling
 * hot-standby Paper JVM consumes minimal memory until promoted via {@code POST /load-world}.
 */
public final class VoidChunkGenerator extends ChunkGenerator {

    private static final BiomeProvider VOID_BIOME_PROVIDER = new VoidBiomeProvider();

    @Override
    public BiomeProvider getDefaultBiomeProvider(WorldInfo worldInfo) {
        return VOID_BIOME_PROVIDER;
    }

    @Override
    public boolean shouldGenerateNoise() {
        return false;
    }

    @Override
    public boolean shouldGenerateSurface() {
        return false;
    }

    @Override
    public boolean shouldGenerateCaves() {
        return false;
    }

    @Override
    public boolean shouldGenerateDecorations() {
        return false;
    }

    @Override
    public boolean shouldGenerateMobs() {
        return false;
    }

    @Override
    public boolean shouldGenerateStructures() {
        return false;
    }

    @Override
    public Location getFixedSpawnLocation(World world, Random random) {
        return new Location(world, 0.5, 64.0, 0.5);
    }

    private static final class VoidBiomeProvider extends BiomeProvider {
        private static final List<Biome> BIOMES = List.of(Biome.THE_VOID);

        @Override
        public Biome getBiome(WorldInfo worldInfo, int x, int y, int z) {
            return Biome.THE_VOID;
        }

        @Override
        public List<Biome> getBiomes(WorldInfo worldInfo) {
            return BIOMES;
        }
    }
}
